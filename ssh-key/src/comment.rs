//! SSH key comment support.

use alloc::{borrow::ToOwned, boxed::Box, string::String, vec::Vec};
use core::{
    convert::Infallible,
    fmt,
    str::{self, FromStr},
};
use encoding::{Decode, Decoder, Encode, Error, Reader, Writer};

/// SSH key or certificate comment (e.g. the owner's email address).
///
/// A [`PrivateKey`] stores its comment as an [RFC4251] `string`, which can contain
/// arbitrary bytes. Use [`Self::as_bytes`] to access the entire comment.
///
/// When encoding a [`PublicKey`] or [`Certificate`] as OpenSSH text, this crate
/// includes only the valid UTF-8 prefix returned by [`Self::as_str_lossy`].
///
/// [RFC4251]: https://datatracker.ietf.org/doc/html/rfc4251#section-5
/// [`Certificate`]: crate::Certificate
/// [`PrivateKey`]: crate::PrivateKey
/// [`PublicKey`]: crate::PublicKey
#[derive(Clone, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Comment(Box<[u8]>);

impl AsRef<[u8]> for Comment {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl AsRef<str> for Comment {
    fn as_ref(&self) -> &str {
        self.as_str_lossy()
    }
}

impl Decode for Comment {
    type Error = Error;

    fn decode(reader: &mut Decoder<impl Reader>) -> encoding::Result<Self> {
        Vec::<u8>::decode(reader).map(Into::into)
    }
}

impl Encode for Comment {
    fn encoded_len(&self) -> Result<usize, Error> {
        self.0.encoded_len()
    }

    fn encode(&self, writer: &mut impl Writer) -> Result<(), Error> {
        self.0.encode(writer)
    }
}

impl FromStr for Comment {
    type Err = Infallible;

    fn from_str(s: &str) -> Result<Comment, Infallible> {
        Ok(s.into())
    }
}

impl From<&str> for Comment {
    fn from(s: &str) -> Comment {
        s.to_owned().into()
    }
}

impl From<String> for Comment {
    fn from(s: String) -> Self {
        s.into_bytes().into()
    }
}

impl From<&[u8]> for Comment {
    fn from(bytes: &[u8]) -> Comment {
        bytes.to_owned().into()
    }
}

impl From<Vec<u8>> for Comment {
    fn from(vec: Vec<u8>) -> Self {
        Self(vec.into_boxed_slice())
    }
}

impl From<Comment> for Vec<u8> {
    fn from(comment: Comment) -> Vec<u8> {
        comment.0.into()
    }
}

impl TryFrom<Comment> for String {
    type Error = Error;

    fn try_from(comment: Comment) -> Result<String, Error> {
        comment.as_str().map(ToOwned::to_owned)
    }
}

impl fmt::Display for Comment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str_lossy())
    }
}

impl Comment {
    /// Interpret the comment as raw binary data.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Interpret the comment as a UTF-8 string.
    ///
    /// # Errors
    /// Returns [`Error::CharacterEncoding`] in the event the underlying bytes cannot be interpreted
    /// as valid UTF-8.
    pub fn as_str(&self) -> Result<&str, Error> {
        Ok(str::from_utf8(&self.0)?)
    }

    /// Return the longest valid UTF-8 prefix, stopping at the first invalid byte.
    #[must_use]
    pub fn as_str_lossy(&self) -> &str {
        self.0
            .utf8_chunks()
            .next()
            .map_or("", |chunk| chunk.valid())
    }

    /// Is the comment empty?
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Get the length of this comment in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }
}

#[cfg(test)]
mod tests {
    use super::Comment;

    #[test]
    fn as_str_lossy_returns_valid_prefix() {
        for (bytes, prefix) in [
            (&b""[..], ""),
            (b"\xfftext", ""),
            (b"hello world\xc3\x28", "hello world"),
            (b"\xc3\xa9\xe2\x82", "\u{e9}"),
        ] {
            assert_eq!(Comment::from(bytes).as_str_lossy(), prefix);
        }
    }
}
