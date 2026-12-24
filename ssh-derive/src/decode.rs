//! Support for deriving the `Decode` trait on structs and enums.

use proc_macro2::TokenStream;
use quote::quote;
use syn::{DataEnum, DeriveInput, Ident, Path, spanned::Spanned};

use crate::attributes::{ContainerAttributes, FieldAttributes, validate_variant_attributes};
use crate::tag::StringTags;

pub(crate) fn try_derive_decode(input: DeriveInput) -> syn::Result<TokenStream> {
    let attrs = ContainerAttributes::try_from(&input)?;
    let encoding = &attrs.encoding;
    let name = &input.ident;
    let body = match &input.data {
        syn::Data::Struct(data) => derive_for_fields(
            &data.fields,
            quote! { Self },
            encoding,
            attrs.try_new.as_ref(),
        )?,
        syn::Data::Enum(data) => derive_for_enum(name, data, &attrs)?,
        syn::Data::Union(_) => abort!(name, "can't derive `Decode` on union types"),
    };
    let body = maybe_length_prefixed_result(attrs.length_prefixed, &body);
    let error_type = attrs
        .error_type
        .unwrap_or_else(|| syn::parse_quote!(#encoding::Error));
    let (impl_generics, type_generics, where_clause) = input.generics.split_for_impl();

    Ok(quote! {
        #[automatically_derived]
        impl #impl_generics #encoding::Decode for #name #type_generics #where_clause {
            type Error = #error_type;

            fn decode(reader: &mut #encoding::Decoder<impl #encoding::Reader>) -> ::core::result::Result<Self, Self::Error> {
                #body
            }
        }
    })
}

fn derive_for_enum(
    enum_name: &Ident,
    DataEnum { variants, .. }: &DataEnum,
    attrs: &ContainerAttributes,
) -> syn::Result<TokenStream> {
    let encoding = &attrs.encoding;
    if let Some(tags) = &attrs.string_tags {
        return derive_string_enum(tags, encoding);
    }
    let discriminant_type = attrs.discriminant_type.as_ref().ok_or_else(|| {
        syn::Error::new(
            enum_name.span(),
            "expected `#[repr(...)]` or `#[ssh(tag = \"string\")]` on enum",
        )
    })?;
    let variant_branches = variants
        .iter()
        .map(|variant| {
            validate_variant_attributes(variant)?;
            let variant_name = &variant.ident;
            let discriminant = variant
                .discriminant
                .as_ref()
                .map(|(_, variant)| variant)
                .ok_or_else(|| {
                    syn::Error::new(
                        variant.span(),
                        "enum variants must have an explicit discriminant to derive `Decode`",
                    )
                })?;
            let body = derive_for_fields(
                &variant.fields,
                quote! { #enum_name::#variant_name },
                encoding,
                None,
            )?;
            Ok(quote! { if discriminant == const { #discriminant } { #body } })
        })
        .collect::<syn::Result<Vec<_>>>()?;
    Ok(quote! {
        let discriminant = <#discriminant_type as #encoding::Decode>::decode(reader)?;
        #(#variant_branches else)* {
            let discriminant = ::core::convert::TryFrom::try_from(discriminant)
                .map_err(|_| #encoding::Error::Overflow)?;
            return Err(::core::convert::From::from(
                #encoding::Error::InvalidDiscriminant(discriminant),
            ));
        }
    })
}

fn derive_string_enum(tags: &StringTags<'_>, encoding: &Path) -> syn::Result<TokenStream> {
    let mut arms = Vec::new();
    let mut max_len = 64;
    for (variant, tag) in &tags.known {
        max_len = max_len.max(tag.value().len());
        let name = &variant.ident;
        let mut body = derive_for_fields(&variant.fields, quote! { Self::#name }, encoding, None)?;
        if tags.body_prefixed {
            body = quote! { reader.read_prefixed(|reader| Ok::<_, Self::Error>(#body))? };
        }
        arms.push(quote! { #tag => #body, });
    }

    let read_tag = read_string_tag(tags, encoding, max_len);
    let fallback = if let Some(other) = tags.other {
        let name = &other.ident;
        let check = tags.check_private(encoding);
        let body = if matches!(other.fields, syn::Fields::Unit) {
            quote! {
                reader.drain_prefixed()?;
                Self::#name
            }
        } else {
            quote! {
                Self::#name(label, <alloc::vec::Vec<u8> as #encoding::Decode>::decode(reader)?)
            }
        };
        quote! { #check #body }
    } else {
        quote! {
            return Err(::core::convert::From::from(
                #encoding::Error::Label(#encoding::LabelError::new(tag))
            ));
        }
    };

    Ok(quote! {
        #read_tag
        match tag {
            #(#arms)*
            _ => { #fallback }
        }
    })
}

fn read_string_tag(tags: &StringTags<'_>, encoding: &Path, max_len: usize) -> TokenStream {
    if let Some(other) = tags.other {
        if !matches!(other.fields, syn::Fields::Unit) {
            // Bound private names before letting String allocate for the tag.
            let limit = tags.private_use.then(|| {
                quote! {
                    if <usize as #encoding::Decode>::decode(&mut reader.clone())? > 64 {
                        return Err(::core::convert::From::from(#encoding::Error::Length));
                    }
                }
            });
            return quote! {
                extern crate alloc;
                #limit
                let label = <alloc::string::String as #encoding::Decode>::decode(reader)?;
                let tag = label.as_str();
            };
        }

        if !tags.private_use {
            // A binary tag too long for any variant can be skipped in place.
            let name = &other.ident;
            return quote! {
                let mut buf = [0u8; #max_len];
                let tag = reader.read_prefixed(|reader| {
                    let len = reader.remaining_len();
                    let Some(bytes) = buf.get_mut(..len) else {
                        reader.drain(len)?;
                        return Ok::<_, #encoding::Error>(None);
                    };
                    Ok(::core::str::from_utf8(reader.read(bytes)?).ok())
                })?;
                let Some(tag) = tag else {
                    reader.drain_prefixed()?;
                    return Ok(Self::#name);
                };
            };
        }
    }

    quote! {
        let mut buf = [0u8; #max_len];
        let tag = reader.read_string(&mut buf)?;
    }
}

/// A constructor receives only wire fields. A literal must initialize every field.
fn derive_for_fields(
    fields: &syn::Fields,
    output_type_or_variant: TokenStream,
    encoding: &Path,
    try_new: Option<&Path>,
) -> syn::Result<TokenStream> {
    let mut field_decoders = Vec::with_capacity(fields.len());

    for field in fields {
        let ty = &field.ty;
        field_decoders.push(match FieldAttributes::try_from(field)? {
            FieldAttributes::Plain => quote! { <#ty as #encoding::Decode>::decode(reader)? },
            FieldAttributes::LengthPrefixed => {
                quote! { reader.read_prefixed(|reader| <#ty as #encoding::Decode>::decode(reader))? }
            }
            FieldAttributes::Skip if try_new.is_some() => continue,
            FieldAttributes::Skip => quote! { ::core::default::Default::default() },
        });
    }

    if let Some(constructor) = try_new {
        return Ok(quote! { #constructor(#(#field_decoders),*)? });
    }

    let body = match fields {
        syn::Fields::Unit => output_type_or_variant,
        syn::Fields::Named(named) => {
            let named = named
                .named
                .iter()
                .map(|field| field.ident.as_ref().expect("named fields are named"));
            quote! { #output_type_or_variant { #(#named: #field_decoders),* } }
        }
        syn::Fields::Unnamed(_) => {
            quote! { #output_type_or_variant ( #(#field_decoders),* ) }
        }
    };

    Ok(body)
}

fn maybe_length_prefixed_result(length_prefix: bool, body: &TokenStream) -> TokenStream {
    if length_prefix {
        quote! {
            reader.read_prefixed(|reader| {
                Ok::<_, Self::Error>({#body})
            })
        }
    } else {
        quote! { Ok({#body}) }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use quote::quote;

    macro_rules! assert_eq_tokens {
        ($left:expr, $right:expr) => {
            assert_eq!($left.to_string(), $right.to_string());
        };
    }

    #[test]
    fn test_maybe_length_prefixed() {
        let actual = maybe_length_prefixed_result(true, &quote! { () });
        let expected = quote! {
            reader.read_prefixed(|reader| {
                Ok::<_, Self::Error>({()})
            })
        };
        assert_eq_tokens!(actual, expected);

        let actual = maybe_length_prefixed_result(false, &quote! { () });
        let expected = quote! { Ok({()}) };
        assert_eq_tokens!(actual, expected);
    }

    #[test]
    fn test_derive_for_fields_named() {
        let fields: syn::FieldsNamed = syn::parse_quote! ({
            a: u32,
            b: String,
            #[ssh(length_prefixed)]
            c: bool
        });
        let actual = derive_for_fields(
            &syn::Fields::Named(fields),
            quote! { Self },
            &syn::parse_quote!(::wire::encoding),
            None,
        )
        .unwrap();
        let expected = quote! {
            Self {
                a: <u32 as ::wire::encoding::Decode>::decode(reader)?,
                b: <String as ::wire::encoding::Decode>::decode(reader)?,
                c: reader.read_prefixed(|reader| <bool as ::wire::encoding::Decode>::decode(reader))?
            }
        };
        assert_eq_tokens!(actual, expected);
    }

    #[test]
    fn test_derive_for_fields_unnamed() {
        let fields: syn::FieldsUnnamed = syn::parse_quote!((
            u32,
            #[ssh(length_prefixed)]
            String,
            bool
        ));
        let actual = derive_for_fields(
            &syn::Fields::Unnamed(fields),
            quote! { Self },
            &syn::parse_quote!(::ssh_encoding),
            None,
        )
        .unwrap();
        let expected = quote! {
            Self (
                <u32 as ::ssh_encoding::Decode>::decode(reader)?,
                reader.read_prefixed(|reader| <String as ::ssh_encoding::Decode>::decode(reader))?,
                <bool as ::ssh_encoding::Decode>::decode(reader)?
            )
        };
        assert_eq_tokens!(actual, expected);
    }

    #[test]
    fn test_derive_for_fields_unit() {
        let actual = derive_for_fields(
            &syn::Fields::Unit,
            quote! { Self },
            &syn::parse_quote!(::ssh_encoding),
            None,
        )
        .unwrap();
        let expected = quote! { Self };
        assert_eq_tokens!(actual, expected);
    }

    #[test]
    fn test_derive_for_fields_bad_attribute() {
        let fields: syn::FieldsNamed = syn::parse_quote! ({
            #[ssh(not_a_valid_attribute)]
            a: u32,
        });
        let actual = derive_for_fields(
            &syn::Fields::Named(fields),
            quote! { Self },
            &syn::parse_quote!(::ssh_encoding),
            None,
        );
        assert!(actual.is_err());
        assert!(
            actual
                .unwrap_err()
                .to_string()
                .contains("unknown attribute")
        );
    }

    #[test]
    fn test_try_derive_decode_for_struct() {
        let input = syn::parse_quote! {
            struct Foo {
                #[ssh(length_prefixed)]
                a: u32,
                b: String,
            }
        };
        let actual = try_derive_decode(input).unwrap();
        let expected = quote! {
            #[automatically_derived]
            impl ::ssh_encoding::Decode for Foo {
                type Error = ::ssh_encoding::Error;

                fn decode(reader: &mut ::ssh_encoding::Decoder<impl ::ssh_encoding::Reader>) -> ::core::result::Result<Self, Self::Error> {
                    Ok({
                        Self {
                            a: reader.read_prefixed(|reader| <u32 as ::ssh_encoding::Decode>::decode(reader))?,
                            b: <String as ::ssh_encoding::Decode>::decode(reader)?
                        }
                    })
                }
            }
        };
        assert_eq!(actual.to_string(), expected.to_string());
    }

    #[test]
    fn test_try_derive_decode_for_enum() {
        let input = syn::parse_quote! {
            #[ssh(length_prefixed, error = crate::Error)]
            #[repr(u8)]
            enum Foo {
                A = 0,
                B = 1,
            }
        };
        let actual = try_derive_decode(input).unwrap();
        let expected = quote! {
            #[automatically_derived]
            impl ::ssh_encoding::Decode for Foo {
                type Error = crate::Error;

                fn decode(reader: &mut ::ssh_encoding::Decoder<impl ::ssh_encoding::Reader>) -> ::core::result::Result<Self, Self::Error> {
                    reader.read_prefixed(|reader| {
                        Ok::<_, Self::Error>({
                            let discriminant = <u8 as ::ssh_encoding::Decode>::decode(reader)?;
                            if discriminant == const { 0 } {
                                Foo::A
                            } else if discriminant == const { 1 } {
                                Foo::B
                            } else {
                                let discriminant = ::core::convert::TryFrom::try_from(discriminant)
                                    .map_err(|_| ::ssh_encoding::Error::Overflow)?;
                                return Err(::core::convert::From::from(
                                    ::ssh_encoding::Error::InvalidDiscriminant(discriminant),
                                ));
                            }
                        })
                    })
                }
            }
        };
        assert_eq!(actual.to_string(), expected.to_string());
    }
}
