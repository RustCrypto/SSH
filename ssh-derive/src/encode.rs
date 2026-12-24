//! Support for deriving the `Encode` trait on structs and enums.

use proc_macro2::{Span, TokenStream};
use quote::{ToTokens, quote};
use syn::{DataEnum, DataStruct, DeriveInput, spanned::Spanned};

use crate::attributes::{ContainerAttributes, FieldAttributes, validate_variant_attributes};
use crate::tag::StringTags;

pub(crate) fn try_derive_encode(input: DeriveInput) -> syn::Result<TokenStream> {
    match input.data {
        syn::Data::Struct(ref data) => try_derive_encode_for_struct(&input, data),
        syn::Data::Enum(ref data) => try_derive_encode_for_enum(&input, data),
        syn::Data::Union(_) => abort!(input.ident, "can't derive `Encode` on union types",),
    }
}

fn try_derive_encode_for_struct(
    input: &DeriveInput,
    DataStruct { fields, .. }: &DataStruct,
) -> syn::Result<TokenStream> {
    let container_attributes = ContainerAttributes::try_from(input)?;
    let encoding = &container_attributes.encoding;
    let mut names = fields_variables(fields, true);
    let (field_lengths, field_encoders) = derive_for_fields(fields, &mut names, encoding)?;
    let (length_prefix_len, length_prefix_encoder) =
        maybe_length_prefix(container_attributes.length_prefixed, encoding);
    let struct_name = &input.ident;
    let (impl_generics, type_generics, where_clause) = input.generics.split_for_impl();

    let writer = writer_ident();
    Ok(quote! {
        #[automatically_derived]
        impl #impl_generics #encoding::Encode for #struct_name #type_generics #where_clause {
            fn encoded_len(&self) -> #encoding::Result<usize> {
                use #encoding::CheckedSum;
                [
                    #length_prefix_len
                    #(#field_lengths),*
                ].checked_sum()
            }

            fn encode(&self, #writer: &mut impl #encoding::Writer) -> #encoding::Result<()> {
                #length_prefix_encoder
                #(#field_encoders)*
                Ok(())
            }
        }
    })
}

fn try_derive_encode_for_enum(
    input: &DeriveInput,
    DataEnum { variants, .. }: &DataEnum,
) -> syn::Result<TokenStream> {
    let enum_name = &input.ident;
    let container_attributes = ContainerAttributes::try_from(input)?;
    let encoding = &container_attributes.encoding;
    let (length_arms, encode_arms) =
        derive_for_variants(&container_attributes, variants.iter(), enum_name)?;
    let (impl_generics, type_generics, where_clause) = input.generics.split_for_impl();

    let writer = writer_ident();
    Ok(quote! {
        #[automatically_derived]
        impl #impl_generics #encoding::Encode for #enum_name #type_generics #where_clause {
            fn encoded_len(&self) -> #encoding::Result<usize> {
                use #encoding::CheckedSum;
                match self {
                    #(#length_arms)*
                }
            }
            fn encode(&self, #writer: &mut impl #encoding::Writer) -> #encoding::Result<()> {
                match self {
                    #(#encode_arms)*
                }
                Ok(())
            }
        }
    })
}

/// Generate encoding code for the given fields, bound to the given names.
///
/// Replace skipped bindings with wildcards for use in enum patterns.
fn derive_for_fields(
    fields: &syn::Fields,
    names: &mut [TokenStream],
    encoding: &syn::Path,
) -> syn::Result<(Vec<TokenStream>, Vec<TokenStream>)> {
    let writer = writer_ident();
    let mut lengths = Vec::new();
    let mut encoders = Vec::new();
    for (field, name) in fields.iter().zip(names) {
        match FieldAttributes::try_from(field)? {
            FieldAttributes::Plain => {
                lengths.push(quote! { #encoding::Encode::encoded_len(#name)? });
                encoders.push(quote! { #encoding::Encode::encode(#name, #writer)?; });
            }
            FieldAttributes::LengthPrefixed => {
                lengths.push(quote! { #encoding::Encode::encoded_len_prefixed(#name)? });
                encoders.push(quote! { #encoding::Encode::encode_prefixed(#name, #writer)?; });
            }
            FieldAttributes::Skip => {
                *name = match &field.ident {
                    Some(ident) => quote! { #ident: _ },
                    None => quote! { _ },
                };
            }
        }
    }

    Ok((lengths, encoders))
}

fn derive_for_variants<'a>(
    container_attributes: &ContainerAttributes,
    variants: impl Iterator<Item = &'a syn::Variant>,
    enum_name: &'a syn::Ident,
) -> syn::Result<(Vec<TokenStream>, Vec<TokenStream>)> {
    if let Some(tags) = &container_attributes.string_tags {
        let mut arms = Vec::new();
        for (variant, tag) in &tags.known {
            arms.push(variant_arms(
                container_attributes,
                enum_name,
                variant,
                quote!(str),
                quote!(#tag),
            )?);
        }

        if let Some(other) = tags.other {
            arms.push(other_arms(container_attributes, tags, other)?);
        }
        return Ok(arms.into_iter().unzip());
    }

    variants
        .map(|variant| {
            validate_variant_attributes(variant)?;
            let ty = container_attributes
                .discriminant_type
                .as_ref()
                .ok_or_else(|| {
                    syn::Error::new(
                        variant.span(),
                        "expected `#[repr(...)]` or `#[ssh(tag = \"string\")]` on enum",
                    )
                })?;
            let (_, value) = variant.discriminant.as_ref().ok_or_else(|| {
                syn::Error::new(
                    variant.span(),
                    "enum variants must have an explicit discriminant to derive `Encode`",
                )
            })?;
            variant_arms(
                container_attributes,
                enum_name,
                variant,
                quote!(#ty),
                quote!(&const { #value }),
            )
        })
        .collect()
}

/// An opaque variant already stores two SSH strings. Never emit a known tag
/// with an unchecked body, even if the caller constructed the variant directly.
fn other_arms(
    attrs: &ContainerAttributes,
    tags: &StringTags<'_>,
    other: &syn::Variant,
) -> syn::Result<(TokenStream, TokenStream)> {
    if matches!(other.fields, syn::Fields::Unit) {
        abort!(
            other,
            "cannot encode a discarded tag and body, use `(String, Vec<u8>)`"
        );
    }
    let name = &other.ident;
    let encoding = &attrs.encoding;
    let writer = writer_ident();
    let (prefix_len, prefix) = maybe_length_prefix(attrs.length_prefixed, encoding);
    let known = tags.known.iter().map(|(_, tag)| tag);
    let check_private = tags.check_private(encoding);
    let check = quote! {
        let tag: &str = tag;
        let body: &[u8] = body;
        #check_private
        if ::core::matches!(tag, #(#known)|*) {
            return Err(#encoding::Error::Label(#encoding::LabelError::new(tag)));
        }
    };
    let length_arm = quote! {
        Self::#name(tag, body) => {
            #check
            [
                #prefix_len
                #encoding::Encode::encoded_len(tag)?,
                #encoding::Encode::encoded_len(body)?,
            ].checked_sum()
        }
    };
    let encode_arm = quote! {
        Self::#name(tag, body) => {
            #check
            #prefix
            #encoding::Encode::encode(tag, #writer)?;
            #encoding::Encode::encode(body, #writer)?;
        }
    };
    Ok((length_arm, encode_arm))
}

fn variant_arms(
    container_attributes: &ContainerAttributes,
    enum_name: &syn::Ident,
    variant: &syn::Variant,
    discriminant_type: TokenStream,
    discriminant: TokenStream,
) -> syn::Result<(TokenStream, TokenStream)> {
    let encoding = &container_attributes.encoding;
    let writer = writer_ident();
    let variant_name = &variant.ident;
    let mut names = fields_variables(&variant.fields, false);
    let (field_lengths, field_encoders) = derive_for_fields(&variant.fields, &mut names, encoding)?;
    let match_variant = match &variant.fields {
        syn::Fields::Unit => quote! {},
        syn::Fields::Named(_) => quote! { {#(#names),*} },
        syn::Fields::Unnamed(_) => quote! { (#(#names),*)  },
    };

    let (length_prefix_len, length_prefix_encoder) =
        maybe_length_prefix(container_attributes.length_prefixed, encoding);
    let (body_prefix_len, body_prefix) = if container_attributes
        .string_tags
        .as_ref()
        .is_some_and(|tags| tags.body_prefixed)
    {
        (
            quote! { #encoding::Encode::encoded_len(&0usize)?, },
            quote! {
                #encoding::Encode::encode(
                    &#encoding::CheckedSum::checked_sum([#(#field_lengths),*])?, #writer
                )?;
            },
        )
    } else {
        (quote! {}, quote! {})
    };
    let length_arm = quote! {
        #enum_name::#variant_name #match_variant => {
            [
                #length_prefix_len
                <#discriminant_type as #encoding::Encode>::encoded_len(#discriminant)?,
                #body_prefix_len
                #(#field_lengths),*
            ].checked_sum()
        }
    };
    let encode_arm = quote! {
        #enum_name::#variant_name #match_variant => {
            #length_prefix_encoder
            <#discriminant_type as #encoding::Encode>::encode(#discriminant, #writer)?;
            #body_prefix
            #(#field_encoders)*
        }
    };

    Ok((length_arm, encode_arm))
}

/// Generate length prefixing code or empty token streams if not needed.
fn maybe_length_prefix(length_prefix: bool, encoding: &syn::Path) -> (TokenStream, TokenStream) {
    let writer = writer_ident();
    if length_prefix {
        (
            quote! { #encoding::Encode::encoded_len(&0usize)?, },
            quote! {{
                let len = #encoding::Encode::encoded_len(self)? - #encoding::Encode::encoded_len(&0usize)?;
                #encoding::Encode::encode(&len, #writer)?;
            }},
        )
    } else {
        (quote! {}, quote! {})
    }
}

/// Generate a list of field variables for a struct or enum variant.
///
/// If `use_self` is true, the fields are accessed using `self.<name>` (for struct fields).
/// Otherwise, the fields are accessed directly (for enum variants and match expressions).
fn fields_variables(fields: &syn::Fields, use_self: bool) -> Vec<TokenStream> {
    match &fields {
        syn::Fields::Unit => Vec::new(),
        syn::Fields::Named(field_names) => field_names
            .named
            .iter()
            .map(|field| {
                (
                    field
                        .ident
                        .as_ref()
                        .expect("named fields are named")
                        .to_token_stream(),
                    matches!(field.ty, syn::Type::Reference(_)),
                )
            })
            .map(|(name, is_ref)| match (use_self, is_ref) {
                (true, true) => quote! { self.#name }, // Avoid double referencing.
                (true, false) => quote! { &self.#name }, // Reference the field.
                (false, _) => name, // Not via self, so variable should already be a reference.
            })
            .collect(),

        syn::Fields::Unnamed(field_types) => field_types
            .unnamed
            .iter()
            .enumerate()
            .map(|(i, field)| {
                if use_self {
                    let index = syn::Index::from(i);
                    if let syn::Type::Reference(_) = field.ty {
                        quote! { self.#index }
                    } else {
                        quote! { &self.#index }
                    }
                } else {
                    syn::Ident::new(&format!("field_{i}"), fields.span()).to_token_stream()
                }
            })
            .collect(),
    }
}

/// Keep the generated parameter distinct from bindings taken from enum fields.
fn writer_ident() -> syn::Ident {
    syn::Ident::new("writer", Span::mixed_site())
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::iter;
    use proc_macro2::Span;
    use quote::quote;

    macro_rules! assert_eq_tokens {
        ($left:expr, $right:expr) => {
            assert_eq!($left.to_string(), $right.to_string());
        };
    }

    #[test]
    fn test_field_variables_unit() {
        let fields = syn::Fields::Unit;
        assert!(fields_variables(&fields, true).is_empty());
        assert!(fields_variables(&fields, false).is_empty());
    }

    #[test]
    fn test_field_variables_named() {
        let fields = syn::Fields::Named(syn::parse_quote! {{ a: u8, b: &u8 }});
        let names = fields_variables(&fields, true);
        assert_eq_tokens!(names[0], quote! { &self.a });
        assert_eq_tokens!(names[1], quote! { self.b });
        let names = fields_variables(&fields, false);
        assert_eq_tokens!(names[0], quote! { a });
        assert_eq_tokens!(names[1], quote! { b });
    }

    #[test]
    fn test_field_variables_unnamed() {
        let fields = syn::Fields::Unnamed(syn::parse_quote! { (u8, &u8) });
        let names = fields_variables(&fields, true);
        assert_eq_tokens!(names[0], quote! { &self.0 });
        assert_eq_tokens!(names[1], quote! { self.1 });
        let names = fields_variables(&fields, false);
        assert_eq_tokens!(names[0], quote! { field_0 });
        assert_eq_tokens!(names[1], quote! { field_1 });
    }

    #[test]
    fn test_maybe_length_prefix() {
        let encoding = syn::parse_quote!(::wire::encoding);
        let (len, encoder) = maybe_length_prefix(true, &encoding);
        assert_eq_tokens!(
            len,
            quote! { ::wire::encoding::Encode::encoded_len(&0usize)?, }
        );
        assert_eq_tokens!(
            encoder,
            quote! {{
                let len = ::wire::encoding::Encode::encoded_len(self)? - ::wire::encoding::Encode::encoded_len(&0usize)?;
                ::wire::encoding::Encode::encode(&len, writer)?;
            }}
        );

        let (len, encoder) = maybe_length_prefix(false, &encoding);
        assert_eq_tokens!(len, quote! {});
        assert_eq_tokens!(encoder, quote! {});
    }

    #[test]
    fn test_derive_for_fields() {
        let fields =
            syn::Fields::Named(syn::parse_quote! {{ a: u8, #[ssh(length_prefixed)] b: &u8 }});
        let mut names = fields_variables(&fields, true);
        let (lengths, encoders) =
            derive_for_fields(&fields, &mut names, &syn::parse_quote!(::ssh_encoding)).unwrap();
        assert_eq_tokens!(
            lengths[0],
            quote! { ::ssh_encoding::Encode::encoded_len(&self.a)? }
        );
        assert_eq_tokens!(
            encoders[0],
            quote! { ::ssh_encoding::Encode::encode(&self.a, writer)?; }
        );
        assert_eq_tokens!(
            lengths[1],
            quote! { ::ssh_encoding::Encode::encoded_len_prefixed(self.b)? }
        );
        assert_eq_tokens!(
            encoders[1],
            quote! { ::ssh_encoding::Encode::encode_prefixed(self.b, writer)?; }
        );
    }

    #[test]
    fn test_derive_for_fields_bad_attribute() {
        let fields = syn::Fields::Named(syn::parse_quote! {{ #[ssh(not_an_attribute)] a: u8 }});
        let mut names = fields_variables(&fields, true);
        let err =
            derive_for_fields(&fields, &mut names, &syn::parse_quote!(::ssh_encoding)).unwrap_err();
        assert_eq!(err.to_string(), "unknown attribute");
    }

    #[test]
    fn test_derive_for_variants_no_repr() {
        let variant: syn::Variant = syn::parse_quote! { Bar };
        let enum_name = syn::Ident::new("Foo", variant.span());
        let container_attributes = ContainerAttributes {
            discriminant_type: None,
            string_tags: None,
            encoding: syn::parse_quote!(::ssh_encoding),
            length_prefixed: false,
            error_type: None,
            try_new: None,
        };
        let err = derive_for_variants(&container_attributes, iter::once(&variant), &enum_name)
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "expected `#[repr(...)]` or `#[ssh(tag = \"string\")]` on enum"
        );
    }

    #[test]
    fn test_derive_for_variants_no_explicit_discriminant() {
        let variant: syn::Variant = syn::parse_quote! { Bar }; // Variant without ` = 123` discriminant.
        let enum_name = syn::Ident::new("Foo", variant.span());
        let container_attributes = ContainerAttributes {
            discriminant_type: Some(quote! { u8 }),
            string_tags: None,
            encoding: syn::parse_quote!(::ssh_encoding),
            length_prefixed: false,
            error_type: None,
            try_new: None,
        };
        let err = derive_for_variants(&container_attributes, iter::once(&variant), &enum_name)
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "enum variants must have an explicit discriminant to derive `Encode`"
        );
    }

    #[test]
    fn test_derive_for_variants() {
        let variants: [syn::Variant; 2] = [
            syn::parse_quote! { Foo(u8, u8) = 1 },
            syn::parse_quote! { Bar { a: u8, #[ssh(length_prefixed)] b: &u8 } = 2 },
        ];
        let enum_name = syn::Ident::new("Enum", Span::call_site());
        let container_attributes = ContainerAttributes {
            discriminant_type: Some(quote! { u8 }),
            string_tags: None,
            encoding: syn::parse_quote!(::ssh_encoding),
            length_prefixed: false,
            error_type: None,
            try_new: None,
        };
        let (length_arms, encode_arms) =
            derive_for_variants(&container_attributes, variants.iter(), &enum_name).unwrap();
        assert_eq_tokens!(
            length_arms[0],
            quote! {
                Enum::Foo (field_0, field_1) => {
                    [
                        <u8 as ::ssh_encoding::Encode>::encoded_len(&const { 1 })?,
                        ::ssh_encoding::Encode::encoded_len(field_0)?,
                        ::ssh_encoding::Encode::encoded_len(field_1)?
                    ].checked_sum()
                }
            }
        );
        assert_eq_tokens!(
            encode_arms[0],
            quote! {
                Enum::Foo(field_0, field_1) => {
                    <u8 as ::ssh_encoding::Encode>::encode(&const { 1 }, writer)?;
                    ::ssh_encoding::Encode::encode(field_0, writer)?;
                    ::ssh_encoding::Encode::encode(field_1, writer)?;
                }
            }
        );
        assert_eq_tokens!(
            length_arms[1],
            quote! {
                Enum::Bar {a, b} => {
                    [
                        <u8 as ::ssh_encoding::Encode>::encoded_len(&const { 2 })?,
                        ::ssh_encoding::Encode::encoded_len(a)?,
                        ::ssh_encoding::Encode::encoded_len_prefixed(b)?
                    ].checked_sum()
                }
            }
        );
        assert_eq_tokens!(
            encode_arms[1],
            quote! {
                Enum::Bar {a, b} => {
                    <u8 as ::ssh_encoding::Encode>::encode(&const { 2 }, writer)?;
                    ::ssh_encoding::Encode::encode(a, writer)?;
                    ::ssh_encoding::Encode::encode_prefixed(b, writer)?;
                }
            }
        );
    }

    #[test]
    fn test_derive_for_struct() {
        let input: DeriveInput = syn::parse_quote! {
            #[ssh(length_prefixed)]
            struct Foo {
                a: u8,
                #[ssh(length_prefixed)]
                b: &u8,
            }
        };
        let output = try_derive_encode(input).unwrap();
        assert_eq_tokens!(
            output,
            quote! {
                #[automatically_derived]
                impl ::ssh_encoding::Encode for Foo {
                    fn encoded_len(&self) -> ::ssh_encoding::Result<usize> {
                        use ::ssh_encoding::CheckedSum;
                        [
                            ::ssh_encoding::Encode::encoded_len(&0usize)?,
                            ::ssh_encoding::Encode::encoded_len(&self.a)?,
                            ::ssh_encoding::Encode::encoded_len_prefixed(self.b)?
                        ].checked_sum()
                    }

                    fn encode(&self, writer: &mut impl ::ssh_encoding::Writer) -> ::ssh_encoding::Result<()> {
                        {
                            let len = ::ssh_encoding::Encode::encoded_len(self)? - ::ssh_encoding::Encode::encoded_len(&0usize)?;
                            ::ssh_encoding::Encode::encode(&len, writer)?;
                        }
                        ::ssh_encoding::Encode::encode(&self.a, writer)?;
                        ::ssh_encoding::Encode::encode_prefixed(self.b, writer)?;
                        Ok(())
                    }
                }
            }
        );
    }

    #[test]
    fn test_derive_for_enum() {
        let input: DeriveInput = syn::parse_quote! {
            #[repr(u8)]
            enum Enum {
                Foo(u8, u8) = 1,
                Bar { a: u8, #[ssh(length_prefixed)] b: &u8 } = 2,
            }
        };
        let output = try_derive_encode(input).unwrap();
        assert_eq_tokens!(
            output,
            quote! {
                #[automatically_derived]
                impl ::ssh_encoding::Encode for Enum {
                    fn encoded_len(&self) -> ::ssh_encoding::Result<usize> {
                        use ::ssh_encoding::CheckedSum;
                        match self {
                            Enum::Foo (field_0, field_1) => {
                                [
                                    <u8 as ::ssh_encoding::Encode>::encoded_len(&const { 1 })?,
                                    ::ssh_encoding::Encode::encoded_len(field_0)?,
                                    ::ssh_encoding::Encode::encoded_len(field_1)?
                                ].checked_sum()
                            }
                            Enum::Bar {a, b} => {
                                [
                                    <u8 as ::ssh_encoding::Encode>::encoded_len(&const { 2 })?,
                                    ::ssh_encoding::Encode::encoded_len(a)?,
                                    ::ssh_encoding::Encode::encoded_len_prefixed(b)?
                                ].checked_sum()
                            }
                        }
                    }
                    fn encode(&self, writer: &mut impl ::ssh_encoding::Writer) -> ::ssh_encoding::Result<()> {
                        match self {
                            Enum::Foo(field_0, field_1) => {
                                <u8 as ::ssh_encoding::Encode>::encode(&const { 1 }, writer)?;
                                ::ssh_encoding::Encode::encode(field_0, writer)?;
                                ::ssh_encoding::Encode::encode(field_1, writer)?;
                            }
                            Enum::Bar {a, b} => {
                                <u8 as ::ssh_encoding::Encode>::encode(&const { 2 }, writer)?;
                                ::ssh_encoding::Encode::encode(a, writer)?;
                                ::ssh_encoding::Encode::encode_prefixed(b, writer)?;
                            }
                        }
                        Ok(())
                    }
                }
            }
        );
    }
}
