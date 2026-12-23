#![crate_type = "proc-macro"]
#![doc = include_str!("../README.md")]

//! ## About
//! Custom derive support for the [`ssh-encoding`] crate.
//!
//! Note that this crate shouldn't be used directly, but instead accessed
//! by using the `derive` feature of the [`ssh-encoding`] crate, which re-exports this crate's
//! macros from the toplevel.
//!
//! [`ssh-encoding`]: ../ssh-encoding

macro_rules! abort {
    ( $tokens:expr, $message:expr $(,)? ) => {
        return Err(syn::Error::new_spanned($tokens, $message))
    };
}

mod attributes;
mod decode;
mod encode;
mod tag;

use proc_macro::TokenStream;
use syn::{DeriveInput, parse_macro_input};

/// Derive the [`Decode`][1] trait for a struct or enum.
///
/// Use `#[ssh(crate = path)]` on the type to select the path to `ssh-encoding`.
/// The default is `::ssh_encoding`.
///
/// Use `#[ssh(error = crate::Error)]` on the type to override the default
/// `ssh_encoding::Error`. The chosen type must implement `From<ssh_encoding::Error>`
/// and `From` for each field's decoding error.
///
/// Use `#[ssh(skip)]` on a field to initialize it with `Default::default()`
/// without consuming any input.
///
/// Use `#[ssh(try_new = Self::new)]` on a struct to call a fallible constructor
/// with the non-skipped fields in declaration order. The constructor initializes
/// skipped fields itself and returns `Result<Self, E>`. The decoding error type
/// must implement `From<E>`.
///
/// Use `#[ssh(tag = "string")]` on an enum and `#[ssh(tag = "...")]` on
/// each variant to dispatch on an SSH string. Unknown tags are rejected
/// unless a length-prefixed body and an explicit `#[ssh(other)]` are used.
///
/// [1]: https://docs.rs/ssh-encoding/latest/ssh_encoding/trait.Decode.html
#[proc_macro_derive(Decode, attributes(ssh))]
pub fn derive_decode(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    match decode::try_derive_decode(input) {
        Ok(t) => t.into(),
        Err(e) => e.to_compile_error().into(),
    }
}

/// Derive the [`Encode`][1] trait for a struct or enum.
///
/// Use `#[ssh(crate = path)]` on the type to select the path to `ssh-encoding`.
/// The default is `::ssh_encoding`.
///
/// Use `#[ssh(skip)]` on a field to omit it from both `encoded_len` and `encode`.
///
/// Use `#[ssh(tag = "string")]` on an enum and `#[ssh(tag = "...")]` on
/// each variant to write an SSH string before its fields. Add
/// `body = "length_prefixed"` to prefix the fields with their byte length.
///
/// [1]: https://docs.rs/ssh-encoding/latest/ssh_encoding/trait.Encode.html
#[proc_macro_derive(Encode, attributes(ssh))]
pub fn derive_encode(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    match encode::try_derive_encode(input) {
        Ok(t) => t.into(),
        Err(e) => e.to_compile_error().into(),
    }
}

#[cfg(test)]
mod tests {
    use super::{decode, encode};
    use quote::quote;

    #[test]
    fn reject_ssh_attributes_on_numeric_variants() {
        for derive in [encode::try_derive_encode, decode::try_derive_decode] {
            for option in [
                quote!(length_prefixed),
                quote!(error = crate::Error),
                quote!(unknown),
                quote!(tag = "a"),
                quote!(other),
            ] {
                let input = syn::parse_quote! {
                    #[repr(u8)]
                    enum Message {
                        #[ssh(#option)]
                        Data(u8) = 1,
                    }
                };
                let err = derive(input).expect_err("variant attribute should be rejected");
                assert_eq!(
                    err.to_string(),
                    "variant attributes require `#[ssh(tag = \"string\")]`"
                );
            }
        }
    }

    #[test]
    fn reject_invalid_string_tags() {
        let framed = r#"#[ssh(body = "length_prefixed")]"#;
        for (attrs, variant, message) in [
            ("", "B", "missing"),
            ("", r#"#[ssh(tag = "\x61")] B"#, "duplicate SSH string tag"),
            ("", r#"#[ssh(tag = "b")] B = 1"#, "numeric discriminants"),
            ("#[repr(u8)]", "", "cannot combine"),
            ("#[ssh(private_use)]", "", "private-use name"),
            ("", "#[ssh(other)] B", "requires"),
            ("", r#"#[ssh(tag = "b", other)] B"#, "only one"),
            (framed, "#[ssh(other)] B(u8)", "unit variant"),
            (
                framed,
                "#[ssh(other)] B, #[ssh(other)] C",
                "duplicate `other`",
            ),
            (
                framed,
                "#[ssh(other)] B(String, #[ssh(length_prefixed)] Vec<u8>)",
                "already length-prefixed",
            ),
            (
                framed,
                "#[ssh(other)] B(#[ssh(skip)] String, Vec<u8>)",
                "cannot skip",
            ),
        ] {
            let source = format!(
                r#"{attrs} #[ssh(tag = "string")] enum Message {{ #[ssh(tag = "a")] A, {variant} }}"#
            );
            for derive in [encode::try_derive_encode, decode::try_derive_decode] {
                let input = syn::parse_str(&source).expect("valid enum");
                let err = derive(input).expect_err("invalid tag configuration");
                assert!(err.to_string().contains(message), "{err}");
            }
        }
    }

    #[test]
    fn reject_invalid_field_and_constructor_attributes() {
        for (source, message) in [
            ("struct S(#[ssh(skip, skip)] u8);", "duplicate `skip`"),
            (
                "struct S(#[ssh(skip, length_prefixed)] u8);",
                "cannot combine",
            ),
            (
                "struct S(#[ssh(length_prefixed)] #[ssh(skip)] u8);",
                "cannot combine",
            ),
            ("#[ssh(skip)] struct S;", "unknown attribute"),
            ("struct S(#[ssh(try_new = f)] u8);", "unknown attribute"),
            (
                "#[ssh(try_new = f, try_new = g)] struct S;",
                "duplicate `try_new`",
            ),
            (
                "#[repr(u8)] #[ssh(try_new = f)] enum E { A = 1 }",
                "requires a struct",
            ),
        ] {
            for derive in [encode::try_derive_encode, decode::try_derive_decode] {
                let input = syn::parse_str(source).expect("valid item");
                let err = derive(input).expect_err("invalid attributes");
                assert!(err.to_string().contains(message), "{err}");
            }
        }
    }

    #[test]
    fn reject_invalid_container_attributes() {
        for derive in [encode::try_derive_encode, decode::try_derive_decode] {
            for option in [
                quote!(private_use),
                quote!(body = "length_prefixed"),
                quote!(tag = "unknown"),
                quote!(tag = "string", tag = "string"),
                quote!(tag = "string", body = "invalid"),
            ] {
                let input = syn::parse_quote! {
                    #[ssh(#option)]
                    enum Message {
                        #[ssh(tag = "a")]
                        A,
                    }
                };
                assert!(derive(input).is_err());
            }
            let input = syn::parse_quote! {
                #[ssh(tag = "string")]
                struct Message;
            };
            assert!(derive(input).is_err());
        }
    }

    #[test]
    fn reject_encode_for_skip_only_variant() {
        let input = syn::parse_quote! {
            #[ssh(tag = "string", body = "length_prefixed")]
            enum Message {
                #[ssh(tag = "a")]
                A,
                #[ssh(other)]
                Other,
            }
        };
        let err = encode::try_derive_encode(input).expect_err("discarded data");
        assert!(err.to_string().contains("cannot encode"));
    }

    #[test]
    fn reject_duplicate_error_type() {
        let input = syn::parse_quote! {
            #[ssh(error = First)]
            #[ssh(error = Second)]
            struct Message;
        };
        let err = decode::try_derive_decode(input).expect_err("duplicate error type");
        assert_eq!(err.to_string(), "duplicate `error` attribute");
    }

    #[test]
    fn reject_duplicate_crate_path() {
        let input = syn::parse_quote! {
            #[ssh(crate = first, crate = second)]
            struct Message;
        };
        let err = encode::try_derive_encode(input).expect_err("duplicate crate path");
        assert_eq!(err.to_string(), "duplicate `crate` attribute");
    }
}
