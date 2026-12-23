//! Borrowed critical options and extensions in OpenSSH certificates.

use crate::{Error, Result};
use core::{cmp::Ordering, iter::FusedIterator, ops::Index};
use encoding::{Decode, Decoder};

/// The payload of a certificate option, excluding the outer SSH string length.
///
/// A name determines the format of its value. A flag has no bytes, whereas
/// an empty nested SSH string has a four-byte length of zero.
///
/// ```
/// # fn main() -> ssh_key::Result<()> {
/// use ssh_key::certificate::OptionData;
///
/// let flag = OptionData::from_bytes(&[]);
/// assert!(flag.is_flag());
/// assert!(flag.decode_string().is_err());
///
/// let empty = OptionData::from_bytes(&[0; 4]);
/// assert!(!empty.is_flag());
/// assert_eq!(empty.decode_string()?, "");
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct OptionData<'a>(&'a [u8]);

impl<'a> OptionData<'a> {
    /// Borrow a payload without its outer length prefix.
    #[must_use]
    pub const fn from_bytes(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    /// Get the exact bytes of this payload.
    #[must_use]
    pub const fn as_bytes(self) -> &'a [u8] {
        self.0
    }

    /// Does the value have the zero-length payload of a flag?
    #[must_use]
    pub const fn is_flag(self) -> bool {
        self.0.is_empty()
    }

    /// Borrow one complete nested UTF-8 SSH string.
    ///
    /// # Errors
    /// Rejects flags, invalid lengths, non-UTF-8 strings, and trailing data.
    pub fn decode_string(self) -> Result<&'a str> {
        let mut reader = Decoder::from_bytes(self.0)?;
        let value = reader.read_string_ref()?;
        Ok(reader.finish(value)?)
    }

    /// Decode a complete option-specific payload with [`Decode`].
    ///
    /// ```
    /// # fn main() -> ssh_key::Result<()> {
    /// use ssh_key::{certificate::OptionData, encoding::Decode};
    ///
    /// #[derive(Decode)]
    /// #[ssh(crate = ssh_key::encoding)]
    /// struct Limit {
    ///     seconds: u32,
    ///     renewable: bool,
    /// }
    ///
    /// let data = OptionData::from_bytes(&[0, 0, 0, 60, 1]);
    /// let limit = data.decode_value::<Limit>()?;
    /// assert_eq!(limit.seconds, 60);
    /// assert!(limit.renewable);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    /// Propagates decoding errors and rejects trailing bytes.
    pub fn decode_value<T: Decode>(self) -> core::result::Result<T, T::Error> {
        let mut reader = Decoder::from_bytes(self.0)?;
        let value = T::decode(&mut reader)?;
        Ok(reader.finish(value)?)
    }
}

impl From<OptionData<'_>> for alloc::vec::Vec<u8> {
    fn from(data: OptionData<'_>) -> Self {
        data.as_bytes().to_vec()
    }
}

/// An immutable, lexically ordered sequence of critical options or extensions.
///
/// The view and its entries borrow the signed bytes. Looking up a name scans
/// the section without allocating. Use [`Self::iter`] to process several entries
/// in one pass. Indexing borrows the raw payload and panics for a missing name.
/// Use [`Self::get`] for optional entries and typed decoding.
///
/// Unknown critical options must be rejected when authorizing a certificate.
/// Unrecognized non-critical extensions may be ignored.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Options<'a>(&'a [u8]);

impl<'a> Options<'a> {
    /// Parse the contents of one section without its outer SSH string length.
    ///
    /// The [certificate format] requires strictly increasing names, which
    /// also makes every option unambiguous. Payloads are opaque here.
    ///
    /// [certificate format]: https://datatracker.ietf.org/doc/html/draft-ietf-sshm-cert#section-2.2
    ///
    /// # Errors
    /// Rejects invalid framing, invalid UTF-8 names, duplicate names, and
    /// entries in the wrong order.
    pub fn from_bytes(bytes: &'a [u8]) -> Result<Self> {
        let mut reader = Decoder::from_bytes(bytes)?;
        let mut previous = None;
        while !reader.is_finished() {
            let (name, _) = entry(&mut reader)?;
            if previous.is_some_and(|prev| prev >= name) {
                return Err(Error::FormatEncoding);
            }
            previous = Some(name);
        }
        Ok(Self(bytes))
    }

    /// The certificate decoder or builder already checked the framing and order.
    pub(super) fn validated(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    /// Borrow the encoded entries without the enclosing length.
    #[must_use]
    pub const fn as_bytes(self) -> &'a [u8] {
        self.0
    }

    /// Is the section empty? Takes constant time.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0.is_empty()
    }

    /// Look up an option by its exact, case-sensitive name.
    #[must_use]
    pub fn get(self, name: &str) -> Option<OptionData<'a>> {
        for (key, data) in self {
            match key.cmp(name) {
                Ordering::Less => (),
                Ordering::Equal => return Some(data),
                Ordering::Greater => break,
            }
        }
        None
    }

    /// Iterate over names and values in their signed order.
    #[must_use]
    pub fn iter(self) -> Iter<'a> {
        Iter::new(self)
    }
}

impl Index<&str> for Options<'_> {
    type Output = [u8];

    fn index(&self, name: &str) -> &Self::Output {
        self.get(name)
            .expect("no such certificate option")
            .as_bytes()
    }
}

impl<'a> IntoIterator for Options<'a> {
    type Item = (&'a str, OptionData<'a>);
    type IntoIter = Iter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Borrowed entries in a certificate option section.
#[derive(Clone, Debug)]
pub struct Iter<'a>(Decoder<&'a [u8]>);

impl<'a> Iter<'a> {
    fn new(options: Options<'a>) -> Self {
        // Both standalone sections and whole certificates fit the decoder's
        // message bound. A subsection cannot be longer than its enclosing message.
        Self(Decoder::from_bytes(options.0).expect("validated option section length"))
    }
}

impl<'a> Iterator for Iter<'a> {
    type Item = (&'a str, OptionData<'a>);

    fn next(&mut self) -> Option<Self::Item> {
        if self.0.is_finished() {
            return None;
        }
        // Only validated, immutable sections can produce an iterator.
        Some(entry(&mut self.0).expect("validated certificate option"))
    }
}

impl FusedIterator for Iter<'_> {}

fn entry<'a>(reader: &mut Decoder<&'a [u8]>) -> encoding::Result<(&'a str, OptionData<'a>)> {
    let name = reader.read_string_ref()?;
    let data = reader.read_string_bytes_ref()?;
    Ok((name, OptionData(data)))
}
