use proc_macro2::TokenStream;
use quote::quote;

use crate::tag::StringTags;

pub(crate) struct ContainerAttributes<'a> {
    pub(crate) encoding: syn::Path,
    pub(crate) length_prefixed: bool,
    pub(crate) discriminant_type: Option<TokenStream>,
    pub(crate) error_type: Option<syn::Type>,
    pub(crate) try_new: Option<syn::Path>,
    pub(crate) string_tags: Option<StringTags<'a>>,
}

impl<'a> TryFrom<&'a syn::DeriveInput> for ContainerAttributes<'a> {
    type Error = syn::Error;

    fn try_from(input: &'a syn::DeriveInput) -> Result<Self, Self::Error> {
        let mut encoding = None;
        let mut length_prefixed = false;
        let mut discriminant_type = None;
        let mut error_type = None;
        let mut try_new = None;
        let mut string_tag = false;
        let mut body_prefixed = false;
        let mut private_use = false;
        for attr in &input.attrs {
            if attr.path().is_ident("ssh") {
                attr.parse_nested_meta(|meta| {
                    // #[ssh(length_prefixed)]
                    if meta.path.is_ident("length_prefixed") {
                        length_prefixed = true;
                    } else if meta.path.is_ident("crate") {
                        if encoding.is_some() {
                            return Err(meta.error("duplicate `crate` attribute"));
                        }
                        encoding = Some(meta.value()?.call(syn::Path::parse_mod_style)?);
                    } else if meta.path.is_ident("error") {
                        if error_type.is_some() {
                            return Err(meta.error("duplicate `error` attribute"));
                        }
                        error_type = Some(meta.value()?.parse()?);
                    } else if meta.path.is_ident("try_new") {
                        if !matches!(input.data, syn::Data::Struct(_)) {
                            return Err(meta.error("`try_new` requires a struct"));
                        }
                        if try_new.is_some() {
                            return Err(meta.error("duplicate `try_new` attribute"));
                        }
                        try_new = Some(meta.value()?.call(syn::Path::parse_mod_style)?);
                    } else if meta.path.is_ident("tag") {
                        if string_tag {
                            return Err(meta.error("duplicate `tag` attribute"));
                        }
                        if meta.value()?.parse::<syn::LitStr>()?.value() != "string" {
                            return Err(meta.error("expected `tag = \"string\"`"));
                        }
                        string_tag = true;
                    } else if meta.path.is_ident("body") {
                        if body_prefixed {
                            return Err(meta.error("duplicate `body` attribute"));
                        }
                        if meta.value()?.parse::<syn::LitStr>()?.value() != "length_prefixed" {
                            return Err(meta.error("expected `body = \"length_prefixed\"`"));
                        }
                        body_prefixed = true;
                    } else if meta.path.is_ident("private_use") {
                        if private_use {
                            return Err(meta.error("duplicate `private_use` attribute"));
                        }
                        private_use = true;
                    } else {
                        return Err(syn::Error::new_spanned(meta.path, "unknown attribute"));
                    }
                    Ok(())
                })?;
            } else if attr.path().is_ident("repr") {
                attr.parse_nested_meta(|meta| {
                    // #[repr(u8)]  or similar
                    // https://doc.rust-lang.org/reference/type-layout.html#primitive-representations
                    if meta.path.is_ident("u8") {
                        discriminant_type = Some(quote! {u8});
                    } else if meta.path.is_ident("u16") {
                        discriminant_type = Some(quote! {u16});
                    } else if meta.path.is_ident("u32") {
                        discriminant_type = Some(quote! {u32});
                    } else if meta.path.is_ident("u64") {
                        discriminant_type = Some(quote! {u64});
                    } else if meta.path.is_ident("u128") {
                        discriminant_type = Some(quote! {u128});
                    } else if meta.path.is_ident("usize") {
                        discriminant_type = Some(quote! {usize});
                    } else if meta.path.is_ident("i8") {
                        discriminant_type = Some(quote! {i8});
                    } else if meta.path.is_ident("i16") {
                        discriminant_type = Some(quote! {i16});
                    } else if meta.path.is_ident("i32") {
                        discriminant_type = Some(quote! {i32});
                    } else if meta.path.is_ident("i64") {
                        discriminant_type = Some(quote! {i64});
                    } else if meta.path.is_ident("i128") {
                        discriminant_type = Some(quote! {i128});
                    } else if meta.path.is_ident("isize") {
                        discriminant_type = Some(quote! {isize});
                    } else {
                        return Err(syn::Error::new_spanned(
                            meta.path,
                            "unsupported repr for deriving Encode/Decode, must be a primitive integer type",
                        ));
                    }
                    Ok(())
                })?;
            }
        }

        let string_tags = if string_tag {
            let syn::Data::Enum(data) = &input.data else {
                abort!(&input.ident, "string tags require an enum");
            };
            if discriminant_type.is_some() {
                abort!(
                    &input.ident,
                    "cannot combine `#[repr(...)]` with string tags"
                );
            }
            Some(StringTags::parse(data, body_prefixed, private_use)?)
        } else {
            if body_prefixed || private_use {
                abort!(
                    &input.ident,
                    "`body` and `private_use` require `#[ssh(tag = \"string\")]`"
                );
            }
            None
        };

        Ok(Self {
            encoding: encoding.unwrap_or_else(|| syn::parse_quote!(::ssh_encoding)),
            length_prefixed,
            discriminant_type,
            error_type,
            try_new,
            string_tags,
        })
    }
}

pub(crate) enum FieldAttributes {
    Plain,
    LengthPrefixed,
    Skip,
}

impl TryFrom<&syn::Field> for FieldAttributes {
    type Error = syn::Error;

    fn try_from(field: &syn::Field) -> Result<Self, Self::Error> {
        let mut mode = Self::Plain;
        for attr in &field.attrs {
            if attr.path().is_ident("ssh") {
                attr.parse_nested_meta(|meta| {
                    let next = if meta.path.is_ident("length_prefixed") {
                        Self::LengthPrefixed
                    } else if meta.path.is_ident("skip") {
                        Self::Skip
                    } else {
                        return Err(syn::Error::new_spanned(meta.path, "unknown attribute"));
                    };
                    match (&mode, &next) {
                        (Self::Skip, Self::Skip) => {
                            return Err(meta.error("duplicate `skip` attribute"));
                        }
                        (Self::Skip, Self::LengthPrefixed) | (Self::LengthPrefixed, Self::Skip) => {
                            return Err(meta.error("cannot combine `skip` and `length_prefixed`"));
                        }
                        _ => mode = next,
                    }
                    Ok(())
                })?;
            }
        }

        Ok(mode)
    }
}

pub(crate) fn validate_variant_attributes(variant: &syn::Variant) -> syn::Result<()> {
    for attr in &variant.attrs {
        if attr.path().is_ident("ssh") {
            abort!(
                attr,
                "variant attributes require `#[ssh(tag = \"string\")]`"
            );
        }
    }
    Ok(())
}
