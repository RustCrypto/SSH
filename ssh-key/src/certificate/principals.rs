//! Principal names borrowed from an OpenSSH certificate.

use core::{
    cmp::Ordering,
    hash::{Hash, Hasher},
    iter::FusedIterator,
};
use encoding::Decoder;

/// The usernames or hostnames listed by the certificate authority.
///
/// Each name borrows the signed bytes. Iteration preserves the original order,
/// duplicates, and empty names. An empty list and a list containing one empty
/// name are distinct.
///
/// Use `names.contains("alice")` to check membership or `names == ["alice"]`
/// to require that Alice is the only principal.
///
/// See [the certificate format, section 2.1.1](https://www.ietf.org/archive/id/draft-ietf-sshm-cert-01.html#section-2.1.1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Principals<'a> {
    bytes: &'a [u8],
    count: usize,
}

impl<'a> Principals<'a> {
    /// Both the decoder and the builder check the count and UTF-8 before
    /// making a certificate available to callers.
    pub(super) fn validated(bytes: &'a [u8], count: usize) -> Self {
        Self { bytes, count }
    }

    /// Number of explicitly listed names. Takes constant time.
    #[must_use]
    pub const fn len(self) -> usize {
        self.count
    }

    /// Does the certificate omit principal restrictions? Takes constant time.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.count == 0
    }

    /// Is this exact name explicitly listed? An empty list returns `false`.
    ///
    /// Applications that allow unrestricted principals can check
    /// `names.is_empty() || names.contains(name)` after checking the certificate role.
    #[must_use]
    pub fn contains(self, name: &str) -> bool {
        self.iter().any(|p| p == name)
    }

    /// Get the name at a zero-based index. This scans from the beginning,
    /// so prefer [`Self::iter`] when reading several names.
    #[must_use]
    pub fn get(self, index: usize) -> Option<&'a str> {
        self.iter().nth(index)
    }

    /// Iterate over the signed names without allocating.
    #[must_use]
    pub fn iter(self) -> Iter<'a> {
        Iter::new(self)
    }
}

impl<'a> IntoIterator for Principals<'a> {
    type Item = &'a str;
    type IntoIter = Iter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl Ord for Principals<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        // Compare names as strings, as for a slice of strings. Comparing
        // the wire bytes would order each name by length before its text.
        self.iter().cmp(other.iter())
    }
}

impl<S: AsRef<str>, const N: usize> PartialEq<[S; N]> for Principals<'_> {
    fn eq(&self, other: &[S; N]) -> bool {
        self.len() == N && self.iter().eq(other.iter().map(AsRef::as_ref))
    }
}

impl PartialOrd for Principals<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Hash for Principals<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // Match the previous slice representation, including its length.
        self.len().hash(state);
        for name in *self {
            name.hash(state);
        }
    }
}

/// An iterator over the UTF-8 names in a certificate's principals field.
#[derive(Clone, Debug)]
pub struct Iter<'a> {
    reader: Decoder<&'a [u8]>,
    remaining: usize,
}

impl<'a> Iter<'a> {
    fn new(names: Principals<'a>) -> Self {
        // Every section of the signed bytes fits the enclosing message bound.
        Self {
            reader: Decoder::from_bytes(names.bytes).expect("validated principals length"),
            remaining: names.count,
        }
    }
}

impl<'a> Iterator for Iter<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<Self::Item> {
        self.remaining = self.remaining.checked_sub(1)?;
        Some(self.reader.read_string_ref().expect("validated principal"))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl ExactSizeIterator for Iter<'_> {}
impl FusedIterator for Iter<'_> {}
