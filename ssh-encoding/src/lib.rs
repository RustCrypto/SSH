#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc = include_str!("../README.md")]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/RustCrypto/media/6ee8e381/logo.svg",
    html_favicon_url = "https://raw.githubusercontent.com/RustCrypto/media/6ee8e381/logo.svg"
)]

//! ## Conventions used in this crate
//!
//! This crate uses the following type labels which are described in [RFC4251 § 5], and also lists
//! types with [`Decode`]/[`Encode`] trait impls which are compatible with this format:
//!
//! ### `byte`, `byte[n]`, `byte[]`: arbitrary 8-bit value (octet) or sequence thereof
//! #### [`Decode`]/[`Encode`] trait impls:
//! - `byte`: `u8`
//! - `byte[n]`: `[u8; N]`
//! - `byte[]`: `Vec<u8>`, `bytes::Bytes` (requires `bytes` crate feature)
//!
//! Fixed length data is sometimes represented as an array of bytes, written
//! `byte[n]` where `n` is the number of bytes in the array.
//!
//! `byte[]` is a newer convention from OpenSSH for describing arbitrary
//! length bytestrings (similar to `string`, see below) but identifies data
//! which is inherently binary in nature, as opposed to text.
//!
//!
//! ### `boolean`: boolean value stored as a single byte
//! #### [`Decode`]/[`Encode`] trait impls: `bool`
//!
//! The value 0 represents FALSE, and the value 1 represents TRUE.  All non-zero
//! values MUST be interpreted as TRUE; however, applications MUST NOT
//! store values other than 0 and 1.
//!
//! ### `uint32`: 32-bit unsigned integer
//! #### [`Decode`]/[`Encode`] trait impls: `u32`, `usize`
//!
//! Stored as four bytes in the order of decreasing significance (network byte order).
//!
//! For example: the value `699921578` (`0x29b7f4aa`) is stored as
//! `29 b7 f4 aa`.
//!
//! ### `uint64`: 64-bit unsigned integer
//! #### [`Decode`]/[`Encode`] trait impls: `u64`
//!
//! Stored as eight bytes in the order of decreasing significance (network byte order).
//!
//! ### `string`: arbitrary length *binary* string
//! #### [`Decode`]/[`Encode`] trait impls: `Vec<u8>`, `String`, `bytes::Bytes` (requires `bytes` crate feature)
//!
//! *NOTE: `string` is effectively equivalent to `byte[]`, however the latter is not defined in
//! [RFC4251] and so trait impls in this crate for bytestring types like `[u8]` and `Vec<u8>`
//! are described as being impls of `string`*.
//!
//! Strings are allowed to contain arbitrary binary data, including null characters and 8-bit
//! characters.
//!
//! They are stored as a `uint32` containing its length (number of bytes that follow) and
//! zero (= empty string) or more bytes that are the value of the string.  Terminating null
//! characters are not used.
//!
//! Strings are also used to store text.  In that case, US-ASCII is used for internal names, and
//! ISO-10646 UTF-8 for text that might be displayed to the user.
//!
//! The terminating null character SHOULD  NOT normally be stored in the string.
//!
//! For example: the US-ASCII string "testing" is represented as `00 00 00 07 t e s t i n g`.
//! The UTF-8 mapping does not alter the encoding of US-ASCII characters.
//!
//! ### `mpint`: multiple precision integers in two's complement format
//! #### [`Decode`]/[`Encode`] trait impls: `Mpint`
//!
//! Stored as a byte string, 8 bits per byte, MSB first (a.k.a. big endian).
//!
//! This crate supports only non-negative values, matching OpenSSH, and enforces a 16384-bit
//! magnitude limit. Negative wire encodings are rejected. A leading zero byte is added when
//! the most significant bit is set. Zero is encoded as an empty string.
//!
//! Decoding accepts redundant leading zeros like OpenSSH, subject to a 2049-byte wire limit
//! (the extra byte must be zero). Encoding always produces the canonical representation.
//! The byte APIs use unsigned magnitudes without sign padding or the length prefix.
//! Use [`MpintRef`] to encode a borrowed magnitude and [`Decoder::read_mpint_bytes`] to decode
//! into caller-provided storage.
//!
//! By convention, a number that is used in modular computations in
//! `Z_n` SHOULD be represented in the range `0 <= x < n`.
//!
//! #### Examples:
//!
//! value (hex)        | representation (hex)
//! -------------------|---------------------
//! `0`                | `00 00 00 00`
//! `9a378f9b2e332a7`  | `00 00 00 08 09 a3 78 f9 b2 e3 32 a7`
//! `80`               | `00 00 00 02 00 80`
//!
//! ### `string` containing a sequence of strings
//! #### [`Decode`]/[`Encode`] trait impls: `Vec<String>`
//!
//! An outer `uint32` length prefix is followed by zero or more SSH `string` values,
//! each with its own `uint32` length prefix. The outer length covers all encoded entries,
//! including their individual length prefixes. Each entry is UTF-8 text.
//!
//! This encoding is used for the valid principals field in OpenSSH certificates.
//!
//! It differs from the `name-list` encoding in [RFC4251 § 5], which stores comma-separated
//! names within a single SSH `string`. This crate does not currently provide a dedicated
//! `name-list` type.
//!
//! [RFC4251]: https://datatracker.ietf.org/doc/html/rfc4251
//! [RFC4251 § 5]: https://datatracker.ietf.org/doc/html/rfc4251#section-5
//!
//! ## Deriving [`Decode`] and [`Encode`]
//!
//! The traits [`Decode`] and [`Encode`] can be derived for structs and enums whose wire fields
//! implement [`Decode`] and [`Encode`], respectively.
//!
//! To use this functionality, enable the `derive` crate feature for `ssh-encoding`.
//! If you import `ssh-encoding` under another name, specify its path on the type,
//! e.g. `#[ssh(crate = encoding)]`. Both derives use this path.
//!
//! ### Example
//!
//! Here is an example of how you could define a handful of the SSH message types:
//!
#![cfg_attr(all(feature = "alloc", feature = "derive"), doc = "```")]
#![cfg_attr(not(all(feature = "alloc", feature = "derive")), doc = "```ignore")]
//! use ssh_encoding::{Decode, Decoder, Encode};
//!
//! #[derive(Debug, PartialEq, Encode, Decode)]
//! #[repr(u8)]
//! enum Message {
//!     Disconnect {
//!         reason_code: u32,
//!         description: String,
//!         language_tag: String,
//!     } = 1,
//!     EcdhInit {
//!         client_public_key: Vec<u8>,
//!     } = 30,
//!     EcdhReply {
//!         host_key: HostKey,
//!         server_public_key: Vec<u8>,
//!         #[ssh(length_prefixed)]
//!         host_signature: HostSignature,
//!     } = 31,
//! }
//!
//! #[derive(Debug, PartialEq, Encode, Decode)]
//! #[ssh(length_prefixed)]
//! struct HostKey {
//!     key_type: String,
//!     ecdsa_curve_identifier: String,
//!     ecdsa_public_key: Vec<u8>,
//! }
//!
//! #[derive(Debug, PartialEq, Encode, Decode)]
//! struct HostSignature {
//!     signature_type: String,
//!     signature: Vec<u8>,
//! }
//!
//! let message = Message::EcdhReply {
//!     host_key: HostKey {
//!         key_type: "ecdsa-sha2-nistp256".into(),
//!         ecdsa_curve_identifier: "nistp256".into(),
//!         ecdsa_public_key: vec![0x01, 0x02, 0x03],
//!     },
//!     server_public_key: vec![0x04, 0x05, 0x06],
//!     host_signature: HostSignature {
//!         signature_type: "ecdsa-sha2-nistp256".into(),
//!         signature: vec![0x07, 0x08, 0x09],
//!     },
//! };
//!
//! let encoded = message.encode_vec()?;
//! assert_eq!(&encoded[..13], &[31, 0, 0, 0, 42, 0, 0, 0, 19, 101, 99, 100, 115]);
//! let decoded = Message::decode(&mut Decoder::from_bytes(&encoded)?)?;
//! assert_eq!(message, decoded);
//! # Ok::<(), ssh_encoding::Error>(())
//! ```
//!
//! ### Skipped fields and fallible constructors
//!
//! Mark a struct or variant field with `#[ssh(skip)]` to leave it out of the wire
//! format. It contributes no bytes to a length prefix and needs neither codec trait.
//! By default, [`Decode`] initializes skipped fields with [`Default::default`].
//!
//! When a struct needs validation or stores values computed from other fields,
//! use `#[ssh(try_new = Self::new)]`. [`Decode`] passes the wire fields to that
//! function in declaration order. The function initializes all skipped fields,
//! so they need no [`Default`] implementation. Its error must convert into the
//! decoding error selected by `#[ssh(error = ...)]`, which defaults to [`Error`].
//!
#![cfg_attr(feature = "derive", doc = "```")]
#![cfg_attr(not(feature = "derive"), doc = "```ignore")]
//! use ssh_encoding::{Decode, Decoder, Encode, Error};
//!
//! #[derive(Debug, Decode, Encode)]
//! #[ssh(try_new = Self::new)]
//! struct Span {
//!     start: u32,
//!     end: u32,
//!     #[ssh(skip)]
//!     len: u32,
//! }
//!
//! impl Span {
//!     fn new(start: u32, end: u32) -> Result<Self, Error> {
//!         let len = end.checked_sub(start).ok_or(Error::Length)?;
//!         Ok(Self { start, end, len })
//!     }
//! }
//!
//! let mut reader = Decoder::from_bytes(&[0, 0, 0, 2, 0, 0, 0, 7])?;
//! let span = Span::decode(&mut reader)?;
//! assert_eq!(span.len, 5);
//! assert_eq!(span.encoded_len()?, 8);
//! # Ok::<(), Error>(())
//! ```
//!
//! ### String-tagged enums
//!
//! Use `#[ssh(tag = "string")]` to encode a case-sensitive [RFC4251 § 5] `string`
//! followed by the variant's fields in declaration order. A unit variant has no
//! fields. Omit `#[repr(...)]` and numeric discriminants.
//!
//! In an [SSH channel request], the message number and recipient channel
//! precede a request name that determines which fields follow. The two enums
//! below model the numeric message type and the string request type.
//!
#![cfg_attr(feature = "derive", doc = "```")]
#![cfg_attr(not(feature = "derive"), doc = "```ignore")]
//! use ssh_encoding::{Decode, Decoder, Encode};
//!
//! #[derive(Debug, PartialEq, Encode, Decode)]
//! #[repr(u8)]
//! enum Message {
//!     ChannelRequest { recipient: u32, request: Request } = 98,
//! }
//!
//! #[derive(Debug, PartialEq, Encode, Decode)]
//! #[ssh(tag = "string")]
//! enum Request {
//!     #[ssh(tag = "shell")]
//!     Shell { want_reply: bool },
//!     #[ssh(tag = "exit-status")]
//!     ExitStatus { want_reply: bool, status: u32 },
//! }
//!
//! let bytes = b"\x62\0\0\0\x07\0\0\0\x0bexit-status\0\0\0\0\x2a";
//! let mut reader = Decoder::from_bytes(bytes)?;
//! let message = Message::decode(&mut reader)?;
//! assert_eq!(reader.finish(message)?, Message::ChannelRequest {
//!     recipient: 7,
//!     request: Request::ExitStatus { want_reply: false, status: 42 },
//! });
//! # Ok::<(), ssh_encoding::Error>(())
//! ```
//!
//! Tags must be unique, even when two literals use different escapes.
//!
#![cfg_attr(feature = "derive", doc = "```compile_fail")]
#![cfg_attr(not(feature = "derive"), doc = "```ignore")]
//! #[derive(ssh_encoding::Encode)]
//! #[ssh(tag = "string")]
//! enum Duplicate {
//!     #[ssh(tag = "shell")]
//!     Shell(bool),
//!     #[ssh(tag = "\x73hell")]
//!     AnotherShell(bool),
//! }
//! ```
//!
//! Use `private_use` for enums whose tags are all [RFC4251 § 6] private-use
//! names, such as OpenSSH's `no-more-sessions@openssh.com`. The derive checks
//! for a nonempty name, one `@`, and a dotted DNS host name. The complete tag
//! is limited to 64 printable ASCII bytes excluding spaces and commas.
//! Standard request names such as `shell` do not qualify.
//!
#![cfg_attr(feature = "derive", doc = "```compile_fail")]
#![cfg_attr(not(feature = "derive"), doc = "```ignore")]
//! #[derive(ssh_encoding::Decode)]
//! #[ssh(tag = "string", private_use)]
//! enum Invalid {
//!     #[ssh(tag = "shell")]
//!     Shell(bool),
//! }
//! ```
//!
//! By default, decoding rejects unknown tags. Add `body = "length_prefixed"`
//! to the enum's `#[ssh(...)]` to encode the fields as a second SSH `string`.
//! Its length excludes the tag and is zero for unit variants. The decoder
//! requires known variants to consume their entire body. The separate
//! `#[ssh(length_prefixed)]` option frames the whole enum, including its tag.
//!
//! With a length-prefixed body, one variant can opt into handling unknown tags.
//!
//! - `#[ssh(other)] Other` skips the tag and body without allocation. This form
//!   supports only `Decode`, since it discards the bytes needed for encoding.
//! - `#[ssh(other)] Other(String, Vec<u8>)` preserves the UTF-8 tag and opaque
//!   body with the `alloc` feature. Encoding rejects tags of known variants.
//!
//! Both forms enforce `private_use` when enabled.
//!
//! [OpenSSH certificates] illustrate both policies. Each entry has a name and
//! a length-prefixed value. Reject unsupported critical options and ignore
//! unsupported extensions. The enclosing list has its own length prefix.
//!
#![cfg_attr(all(feature = "alloc", feature = "derive"), doc = "```")]
#![cfg_attr(not(all(feature = "alloc", feature = "derive")), doc = "```ignore")]
//! use ssh_encoding::{Decode, Decoder, Encode};
//!
//! #[derive(Debug, Decode, Encode)]
//! #[ssh(tag = "string", body = "length_prefixed")]
//! enum CriticalOption {
//!     #[ssh(tag = "force-command")]
//!     ForceCommand(String),
//!     #[ssh(tag = "verify-required")]
//!     VerifyRequired,
//! }
//!
//! #[derive(Debug, PartialEq, Decode)]
//! #[ssh(tag = "string", body = "length_prefixed")]
//! enum Extension {
//!     #[ssh(tag = "permit-pty")]
//!     PermitPty,
//!     #[ssh(other)]
//!     Other,
//! }
//!
//! let option = CriticalOption::ForceCommand("sftp".into());
//! assert_eq!(option.encode_vec()?, b"\0\0\0\x0dforce-command\0\0\0\x08\0\0\0\x04sftp");
//!
//! let mut reader = Decoder::from_bytes(b"\0\0\0\x0apermit-pty\0\0\0\0")?;
//! assert_eq!(Extension::decode(&mut reader)?, Extension::PermitPty);
//!
//! // The same unrecognized entry has different consequences in the two lists.
//! let unknown = b"\0\0\0\x13unknown@example.org\0\0\0\0";
//! assert!(CriticalOption::decode(&mut Decoder::from_bytes(unknown)?).is_err());
//! let mut reader = Decoder::from_bytes(unknown)?;
//! assert_eq!(Extension::decode(&mut reader)?, Extension::Other);
//! reader.ensure_finished()?;
//! # Ok::<(), ssh_encoding::Error>(())
//! ```
//!
//! [RFC4251 § 6]: https://www.rfc-editor.org/rfc/rfc4251.html#section-6
//! [SSH channel request]: https://www.rfc-editor.org/rfc/rfc4254.html#section-5.4
//! [OpenSSH certificates]: https://datatracker.ietf.org/doc/html/draft-miller-ssh-cert#section-2.2

#[cfg(feature = "alloc")]
extern crate alloc;

mod checked;
mod decode;
mod decoder;
mod encode;
mod error;
mod label;
mod mpint;
mod reader;
mod writer;

#[cfg(feature = "base64")]
pub mod base64;
#[cfg(feature = "pem")]
pub mod pem;

pub use crate::{
    checked::CheckedSum,
    decode::Decode,
    decoder::Decoder,
    encode::Encode,
    error::{Error, Result},
    label::{Label, LabelError},
    mpint::MpintRef,
    reader::Reader,
    writer::Writer,
};

#[cfg(feature = "alloc")]
pub use crate::mpint::Mpint;

#[cfg(feature = "base64")]
pub use crate::base64::{Base64Decoder, Base64Reader, Base64Writer};

#[cfg(feature = "bigint")]
pub use bigint;

#[cfg(feature = "bytes")]
pub use bytes;

#[cfg(feature = "digest")]
pub use crate::writer::DigestWriter;
#[cfg(feature = "digest")]
pub use digest;

#[cfg(feature = "pem")]
pub use crate::pem::{DecodePem, EncodePem, PemDecoder};

#[cfg(feature = "derive")]
pub use ssh_derive::{Decode, Encode};

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

#[cfg(feature = "bigint")]
pub use bigint::BoxedUint as Uint;

/// Maximum binary input size accepted by [`Decoder`]: 128 MiB.
///
/// Matches OpenSSH's [`SSHBUF_SIZE_MAX`]. For Base64 and PEM readers, this bounds the decoded
/// binary length, excluding textual encapsulation. Nested scopes are bounded by their parent.
///
/// [`SSHBUF_SIZE_MAX`]: https://github.com/openssh/openssh-portable/blob/1bf5871aead6d73177d727add15ab0f14c258fdf/sshbuf.h#L39
const MAX_MSG_SIZE: usize = 0x800_0000;

/// Fallibly allocate an empty byte buffer with the requested capacity.
#[cfg(feature = "alloc")]
fn vec_with_reserve(capacity: usize) -> Result<Vec<u8>> {
    let mut buffer = Vec::new();
    buffer.try_reserve_exact(capacity)?;
    Ok(buffer)
}

/// Fallibly allocate a zero-filled byte buffer.
#[cfg(feature = "alloc")]
fn vec_zeroed(len: usize) -> Result<Vec<u8>> {
    let mut buffer = vec_with_reserve(len)?;
    buffer.resize(len, 0);
    Ok(buffer)
}

#[cfg(all(test, feature = "derive"))]
mod tests {
    use crate as wire;
    use wire::{Decode, Decoder, Encode};

    #[test]
    fn derive_with_crate_alias() -> wire::Result<()> {
        #[derive(Debug, Decode, Encode, PartialEq)]
        #[repr(u8)]
        #[ssh(crate = wire, length_prefixed)]
        enum Message {
            Data(#[ssh(length_prefixed)] u8) = 1,
        }

        let mut buf = [0; 10];
        let value = Message::Data(42);
        assert_eq!(value.encoded_len()?, buf.len());
        value.encode(&mut buf.as_mut_slice())?;
        assert_eq!(buf, [0, 0, 0, 6, 1, 0, 0, 0, 1, 42]);
        assert_eq!(Message::decode(&mut Decoder::from_bytes(&buf)?)?, value);
        Ok(())
    }
}
