//! Opaque private keys.
//!
//! [`OpaqueKeypair`] represents a keypair meant to be used with an algorithm unknown to this
//! crate, i.e. keypairs that use a custom algorithm as specified in [RFC4251 § 6].
//!
//! They are said to be opaque, because the meaning of their underlying byte representation is not
//! specified.
//!
//! [RFC4251 § 6]: https://www.rfc-editor.org/rfc/rfc4251.html#section-6

use crate::{
    Algorithm, Error, Result,
    public::{OpaquePublicKey, OpaquePublicKeyBytes},
};
use alloc::vec::Vec;
use core::fmt::{self, Debug};
use ctutils::{Choice, CtEq};
use encoding::{Decode, Decoder, Encode, Reader};

/// An opaque keypair.
///
/// The encoded representation of an `OpaqueKeypair` consists of the encoded representation of its
/// [`OpaquePublicKey`] followed by the encoded representation of its [`OpaquePrivateKeyBytes`].
#[derive(Clone, Encode)]
#[ssh(crate = encoding)]
pub struct OpaqueKeypair {
    /// The opaque public key
    pub public: OpaquePublicKey,
    /// The opaque private key
    pub private: OpaquePrivateKeyBytes,
}

impl OpaqueKeypair {
    /// Create a new `OpaqueKeypair`.
    #[must_use]
    pub fn new(private_key: Vec<u8>, public: OpaquePublicKey) -> Self {
        Self {
            public,
            private: OpaquePrivateKeyBytes(private_key),
        }
    }

    /// Get the [`Algorithm`] for this key type.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.public.algorithm()
    }

    /// Decode [`OpaqueKeypair`] for the specified algorithm.
    pub(super) fn decode_as(
        reader: &mut Decoder<impl Reader>,
        algorithm: Algorithm,
    ) -> Result<Self> {
        let key = OpaqueKeypairBytes::decode(reader)?;
        let public = OpaquePublicKey {
            algorithm,
            key: key.public,
        };

        Ok(Self {
            public,
            private: key.private,
        })
    }
}

impl CtEq for OpaqueKeypair {
    fn ct_eq(&self, other: &Self) -> Choice {
        Choice::from(u8::from(self.public == other.public)) & self.private.ct_eq(&other.private)
    }
}

impl Debug for OpaqueKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpaqueKeypair")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl From<&OpaqueKeypair> for OpaquePublicKey {
    fn from(keypair: &OpaqueKeypair) -> OpaquePublicKey {
        keypair.public.clone()
    }
}

/// The underlying representation of an [`OpaqueKeypair`].
///
/// The encoded representation of an `OpaqueKeypairBytes` consists of the encoded representation of
/// its [`OpaquePublicKeyBytes`] followed by the encoded representation of its
/// [`OpaquePrivateKeyBytes`].
#[derive(Decode)]
#[ssh(crate = encoding, error = Error)]
pub struct OpaqueKeypairBytes {
    /// The opaque public key
    pub public: OpaquePublicKeyBytes,
    /// The opaque private key
    pub private: OpaquePrivateKeyBytes,
}

impl Debug for OpaqueKeypairBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpaqueKeypairBytes")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

/// An opaque private key.
///
/// The encoded representation of an `OpaquePrivateKeyBytes` consists of a 4-byte length prefix,
/// followed by its byte representation.
#[derive(Clone, Decode, Encode)]
#[ssh(crate = encoding, error = Error)]
pub struct OpaquePrivateKeyBytes(Vec<u8>);

impl AsRef<[u8]> for OpaquePrivateKeyBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl CtEq for OpaquePrivateKeyBytes {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.as_ref().ct_eq(other.as_ref())
    }
}

impl Debug for OpaquePrivateKeyBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpaquePrivateKeyBytes")
            .finish_non_exhaustive()
    }
}

impl From<Vec<u8>> for OpaquePrivateKeyBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}
