#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc = include_str!("../README.md")]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/RustCrypto/media/6ee8e381/logo.svg",
    html_favicon_url = "https://raw.githubusercontent.com/RustCrypto/media/6ee8e381/logo.svg"
)]

// TODO(tarcieri): hack for `ssh-derive`, which is hardcoding the `ssh_encoding` name
#[cfg(feature = "mlkem768x25519-sha256")]
extern crate encoding as ssh_encoding;

pub mod kex;

pub use cipher::{self, Cipher};
pub use encoding::{self, Decode, Decoder, Encode, Reader, Writer};
pub use key::{
    self, Algorithm, Fingerprint, HashAlg, Kdf, KdfAlg, private::PrivateKey, public::PublicKey,
};

#[cfg(feature = "alloc")]
pub use key::{Signature, certificate::Certificate};
