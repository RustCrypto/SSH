//! String discriminants shared by the two derives.

use proc_macro2::TokenStream;
use quote::quote;
use std::collections::HashSet;
use syn::{DataEnum, Fields, LitStr, Variant};

use crate::attributes::FieldAttributes;

/// Known tags are always matched before the optional catch-all.
pub(crate) struct StringTags<'a> {
    pub(crate) known: Vec<(&'a Variant, LitStr)>,
    pub(crate) other: Option<&'a Variant>,
    pub(crate) body_prefixed: bool,
    pub(crate) private_use: bool,
}

impl<'a> StringTags<'a> {
    pub(crate) fn parse(
        data: &'a DataEnum,
        body_prefixed: bool,
        private_use: bool,
    ) -> syn::Result<Self> {
        let mut known = Vec::new();
        let mut other = None;
        let mut seen = HashSet::new();

        for variant in &data.variants {
            if let Some((_, expr)) = &variant.discriminant {
                abort!(
                    expr,
                    "string-tagged variants cannot have numeric discriminants"
                );
            }

            let mut tag = None;
            let mut catch_all = false;
            for attr in &variant.attrs {
                if attr.path().is_ident("ssh") {
                    attr.parse_nested_meta(|meta| {
                        if tag.is_some() || catch_all {
                            return Err(meta.error("expected only one of `tag` or `other`"));
                        }
                        if meta.path.is_ident("tag") {
                            tag = Some(meta.value()?.parse::<LitStr>()?);
                        } else if meta.path.is_ident("other") {
                            catch_all = true;
                        } else {
                            return Err(meta.error("expected `tag` or `other`"));
                        }
                        Ok(())
                    })?;
                }
            }

            if let Some(tag) = tag {
                let value = tag.value();
                if private_use && !is_private_name(&value) {
                    abort!(tag, "expected an RFC 4251 private-use name (`name@domain`)");
                }
                if !seen.insert(value) {
                    abort!(tag, "duplicate SSH string tag");
                }
                known.push((variant, tag));
            } else if catch_all {
                if !body_prefixed {
                    abort!(
                        variant,
                        "`other` requires `#[ssh(body = \"length_prefixed\")]`"
                    );
                }
                if other.replace(variant).is_some() {
                    abort!(variant, "duplicate `other` variant");
                }
                match &variant.fields {
                    Fields::Unit => (),
                    Fields::Unnamed(fields) if fields.unnamed.len() == 2 => {
                        for field in &fields.unnamed {
                            match FieldAttributes::try_from(field)? {
                                FieldAttributes::Plain => (),
                                FieldAttributes::LengthPrefixed => {
                                    abort!(field, "`other` fields are already length-prefixed");
                                }
                                FieldAttributes::Skip => {
                                    abort!(field, "cannot skip `other` fields")
                                }
                            }
                        }
                    }
                    _ => abort!(variant, "expected a unit variant or `(String, Vec<u8>)`"),
                }
            } else {
                abort!(
                    variant,
                    "missing `#[ssh(tag = \"...\")]` or `#[ssh(other)]`"
                );
            }
        }

        if known.is_empty() {
            abort!(data.enum_token, "expected at least one tagged variant");
        }

        Ok(Self {
            known,
            other,
            body_prefixed,
            private_use,
        })
    }

    /// Validate a dynamic tag before accepting or emitting an opaque body.
    pub(crate) fn check_private(&self, encoding: &syn::Path) -> TokenStream {
        if !self.private_use {
            return TokenStream::new();
        }

        let validator = private_name_check();
        quote! {
            #validator
            if !is_private_name(tag) {
                return Err(::core::convert::From::from(
                    #encoding::Error::Label(#encoding::LabelError::new(tag))
                ));
            }
        }
    }
}

// Check literals in the proc macro. Only open enums also need this check at
// runtime, where a caller or the wire can supply a tag we haven't seen.
macro_rules! private_name_validator {
    ($($item:tt)*) => {
        $($item)*

        fn private_name_check() -> TokenStream {
            quote! { $($item)* }
        }
    };
}

private_name_validator! {
    // RFC 4251 section 6. Restrict the domain to dotted DNS host names.
    // The caller is responsible for controlling the domain.
    fn is_private_name(tag: &str) -> bool {
        let Some((name, domain)) = tag.split_once('@') else {
            return false;
        };

        let domain = domain.strip_suffix('.').unwrap_or(domain);
        let Some((_, tld)) = domain.rsplit_once('.') else {
            return false;
        };

        tag.len() <= 64
            && !name.is_empty()
            && name.bytes().all(|b| b.is_ascii_graphic() && b != b',')
            && !tld.bytes().all(|b| b.is_ascii_digit())
            && domain.split('.').all(|label| {
                !label.is_empty()
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
    }
}

#[cfg(test)]
mod tests {
    use super::is_private_name;

    #[test]
    fn private_names() {
        assert!(is_private_name("test+1@3rd-party.example"));
        assert!(is_private_name("Test@EXAMPLE.org."));
        assert!(is_private_name(&format!("{}@a.b", "x".repeat(60))));
        assert!(!is_private_name(&format!("{}@a.b", "x".repeat(61))));
        for tag in [
            "",
            "a",
            "@a.b",
            "a@",
            "a@@a.b",
            "a,b@a.b",
            "a b@a.b",
            "a\x7f@a.b",
            "a\0@a.b",
            "é@a.b",
            "a@localhost",
            "a@.b",
            "a@a..b",
            "a@-a.b",
            "a@a-.b",
            "a@a.b-",
            "a@a_b.c",
            "a@127.0.0.1",
        ] {
            assert!(!is_private_name(tag), "{tag:?}");
        }
    }
}
