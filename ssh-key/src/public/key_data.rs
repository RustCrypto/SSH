//! Public key data.

use super::{Ed25519PublicKey, SkEd25519};
use crate::{Algorithm, Error, Result};
use encoding::{CheckedSum, Decode, Decoder, Encode, Reader, Writer};

#[cfg(feature = "alloc")]
use {
    super::{DsaPublicKey, OpaquePublicKey, RsaPublicKey},
    crate::Certificate,
    alloc::boxed::Box,
};

#[cfg(feature = "ecdsa")]
use super::{EcdsaPublicKey, SkEcdsaSha2NistP256, SkEcdsaSha2NistP384};

#[cfg(all(feature = "mldsa", feature = "ed25519"))]
use super::MlDsa44Ed25519PublicKey;
#[cfg(all(feature = "mldsa", feature = "p384"))]
use super::MlDsa87P384PublicKey;
#[cfg(feature = "mldsa-standalone")]
use super::MlDsaPublicKey;

#[cfg(feature = "sha2")]
use crate::{Fingerprint, HashAlg};

/// Public key data.
#[derive(Clone, Debug, Eq, Hash, PartialEq, PartialOrd, Ord)]
#[cfg_attr(
    all(feature = "mldsa", not(feature = "alloc")),
    allow(
        clippy::large_enum_variant,
        reason = "heapless ML-DSA keys must be stored inline"
    )
)]
#[non_exhaustive]
pub enum KeyData {
    /// Digital Signature Algorithm (DSA) public key data.
    #[cfg(feature = "alloc")]
    Dsa(DsaPublicKey),

    /// Elliptic Curve Digital Signature Algorithm (ECDSA) public key data.
    #[cfg(feature = "ecdsa")]
    Ecdsa(EcdsaPublicKey),

    /// Ed25519 public key data.
    Ed25519(Ed25519PublicKey),

    /// RSA public key data.
    #[cfg(feature = "alloc")]
    Rsa(RsaPublicKey),

    /// Standalone ML-DSA public key data.
    #[cfg(feature = "mldsa-standalone")]
    MlDsa(MlDsaPublicKey),

    /// MLDSA44-Ed25519 public key data.
    #[cfg(all(feature = "mldsa", feature = "ed25519"))]
    MlDsa44Ed25519(MlDsa44Ed25519PublicKey),

    /// MLDSA87-P384 public key data.
    #[cfg(all(feature = "mldsa", feature = "p384"))]
    MlDsa87P384(MlDsa87P384PublicKey),

    /// Security Key (FIDO/U2F) using ECDSA/NIST P-256 as specified in [PROTOCOL.u2f].
    ///
    /// [PROTOCOL.u2f]: https://cvsweb.openbsd.org/src/usr.bin/ssh/PROTOCOL.u2f?annotate=HEAD
    #[cfg(feature = "ecdsa")]
    SkEcdsaSha2NistP256(SkEcdsaSha2NistP256),

    /// Security Key (FIDO/U2F) using ECDSA/NIST P-384 as specified in [PROTOCOL.u2f].
    ///
    /// [PROTOCOL.u2f]: https://cvsweb.openbsd.org/src/usr.bin/ssh/PROTOCOL.u2f?annotate=HEAD
    #[cfg(feature = "ecdsa")]
    SkEcdsaSha2NistP384(SkEcdsaSha2NistP384),

    /// Security Key (FIDO/U2F) using Ed25519 as specified in [PROTOCOL.u2f].
    ///
    /// [PROTOCOL.u2f]: https://cvsweb.openbsd.org/src/usr.bin/ssh/PROTOCOL.u2f?annotate=HEAD
    SkEd25519(SkEd25519),

    /// Certificate key as specified in [draft-ietf-sshm-cert].
    ///
    /// [draft-ietf-sshm-cert]: https://www.ietf.org/archive/id/draft-ietf-sshm-cert-01.html
    #[cfg(feature = "alloc")]
    Certificate(Box<Certificate>),

    /// Opaque public key data.
    #[cfg(feature = "alloc")]
    Other(OpaquePublicKey),
}

impl KeyData {
    /// Get the [`Algorithm`] for this public key.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        match self {
            #[cfg(feature = "alloc")]
            Self::Dsa(_) => Algorithm::Dsa,
            #[cfg(feature = "ecdsa")]
            Self::Ecdsa(key) => key.algorithm(),
            Self::Ed25519(_) => Algorithm::Ed25519,
            #[cfg(feature = "alloc")]
            Self::Rsa(_) => Algorithm::Rsa { hash: None },
            #[cfg(feature = "mldsa-standalone")]
            Self::MlDsa(key) => key.algorithm(),
            #[cfg(all(feature = "mldsa", feature = "ed25519"))]
            Self::MlDsa44Ed25519(key) => key.algorithm(),
            #[cfg(all(feature = "mldsa", feature = "p384"))]
            Self::MlDsa87P384(key) => key.algorithm(),
            #[cfg(feature = "ecdsa")]
            Self::SkEcdsaSha2NistP256(_) => Algorithm::SkEcdsaSha2NistP256,
            #[cfg(feature = "ecdsa")]
            Self::SkEcdsaSha2NistP384(_) => Algorithm::SkEcdsaSha2NistP384,
            Self::SkEd25519(_) => Algorithm::SkEd25519,
            #[cfg(feature = "alloc")]
            Self::Certificate(cert) => cert.algorithm(),
            #[cfg(feature = "alloc")]
            Self::Other(key) => key.algorithm(),
        }
    }

    /// Get DSA public key if this key is the correct type.
    #[cfg(feature = "alloc")]
    #[must_use]
    pub fn dsa(&self) -> Option<&DsaPublicKey> {
        match self {
            Self::Dsa(key) => Some(key),
            _ => None,
        }
    }

    /// Get ECDSA public key if this key is the correct type.
    #[cfg(feature = "ecdsa")]
    #[must_use]
    pub fn ecdsa(&self) -> Option<&EcdsaPublicKey> {
        match self {
            Self::Ecdsa(key) => Some(key),
            _ => None,
        }
    }

    /// Get Ed25519 public key if this key is the correct type.
    #[must_use]
    pub fn ed25519(&self) -> Option<&Ed25519PublicKey> {
        match self {
            Self::Ed25519(key) => Some(key),
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }

    /// Compute key fingerprint.
    ///
    /// Use [`Default::default()`] to use the default hash function (SHA-256).
    #[cfg(feature = "sha2")]
    #[must_use]
    pub fn fingerprint(&self, hash_alg: HashAlg) -> Fingerprint {
        Fingerprint::new(hash_alg, self)
    }

    /// Get RSA public key if this key is the correct type.
    #[cfg(feature = "alloc")]
    #[must_use]
    pub fn rsa(&self) -> Option<&RsaPublicKey> {
        match self {
            Self::Rsa(key) => Some(key),
            _ => None,
        }
    }

    /// Get the standalone ML-DSA public key if this key is the correct type.
    #[cfg(feature = "mldsa-standalone")]
    #[must_use]
    pub fn mldsa(&self) -> Option<&MlDsaPublicKey> {
        match self {
            Self::MlDsa(key) => Some(key),
            _ => None,
        }
    }

    /// Get MLDSA44-Ed25519 public key if this key is the correct type.
    #[cfg(all(feature = "mldsa", feature = "ed25519"))]
    #[must_use]
    pub fn mldsa44_ed25519(&self) -> Option<&MlDsa44Ed25519PublicKey> {
        match self {
            Self::MlDsa44Ed25519(key) => Some(key),
            _ => None,
        }
    }

    /// Get MLDSA87-P384 public key if this key is the correct type.
    #[cfg(all(feature = "mldsa", feature = "p384"))]
    #[must_use]
    pub fn mldsa87_p384(&self) -> Option<&MlDsa87P384PublicKey> {
        match self {
            Self::MlDsa87P384(key) => Some(key),
            _ => None,
        }
    }

    /// Get FIDO/U2F ECDSA/NIST P-256 public key if this key is the correct type.
    #[cfg(feature = "ecdsa")]
    #[must_use]
    pub fn sk_ecdsa_p256(&self) -> Option<&SkEcdsaSha2NistP256> {
        match self {
            Self::SkEcdsaSha2NistP256(sk) => Some(sk),
            _ => None,
        }
    }

    /// Get FIDO/U2F ECDSA/NIST P-384 public key if this key is the correct type.
    #[cfg(feature = "ecdsa")]
    #[must_use]
    pub fn sk_ecdsa_p384(&self) -> Option<&SkEcdsaSha2NistP384> {
        match self {
            Self::SkEcdsaSha2NistP384(sk) => Some(sk),
            _ => None,
        }
    }

    /// Get FIDO/U2F Ed25519 public key if this key is the correct type.
    #[must_use]
    pub fn sk_ed25519(&self) -> Option<&SkEd25519> {
        match self {
            Self::SkEd25519(sk) => Some(sk),
            _ => None,
        }
    }

    /// Get the custom, opaque public key if this key is the correct type.
    #[cfg(feature = "alloc")]
    #[must_use]
    pub fn other(&self) -> Option<&OpaquePublicKey> {
        match self {
            Self::Other(key) => Some(key),
            _ => None,
        }
    }

    /// Get the certificate if this key is the correct type.
    #[cfg(feature = "alloc")]
    #[must_use]
    pub fn certificate(&self) -> Option<&Certificate> {
        match self {
            Self::Certificate(certificate) => Some(certificate.as_ref()),
            _ => None,
        }
    }

    /// Get the certificate, consuming the [`KeyData`], if this key is the correct type.
    #[cfg(feature = "alloc")]
    #[must_use]
    pub fn into_certificate(self) -> Option<Certificate> {
        match self {
            Self::Certificate(certificate) => Some(*certificate),
            _ => None,
        }
    }

    /// Is this key a DSA key?
    #[cfg(feature = "alloc")]
    #[must_use]
    pub fn is_dsa(&self) -> bool {
        matches!(self, Self::Dsa(_))
    }

    /// Is this key an ECDSA key?
    #[cfg(feature = "ecdsa")]
    #[must_use]
    pub fn is_ecdsa(&self) -> bool {
        matches!(self, Self::Ecdsa(_))
    }

    /// Is this key an Ed25519 key?
    #[must_use]
    pub fn is_ed25519(&self) -> bool {
        matches!(self, Self::Ed25519(_))
    }

    /// Is this key an RSA key?
    #[cfg(feature = "alloc")]
    #[must_use]
    pub fn is_rsa(&self) -> bool {
        matches!(self, Self::Rsa(_))
    }

    /// Is this a standalone ML-DSA key?
    #[cfg(feature = "mldsa-standalone")]
    #[must_use]
    pub fn is_mldsa(&self) -> bool {
        matches!(self, Self::MlDsa(_))
    }

    /// Is this key an ML-DSA-44/Ed25519 composite key?
    #[cfg(all(feature = "mldsa", feature = "ed25519"))]
    #[must_use]
    pub fn is_mldsa44_ed25519(&self) -> bool {
        matches!(self, Self::MlDsa44Ed25519(_))
    }

    /// Is this key an ML-DSA-87/P-384 composite key?
    #[cfg(all(feature = "mldsa", feature = "p384"))]
    #[must_use]
    pub fn is_mldsa87_p384(&self) -> bool {
        matches!(self, Self::MlDsa87P384(_))
    }

    /// Is this key a FIDO/U2F ECDSA/NIST P-256 key?
    #[cfg(feature = "ecdsa")]
    #[must_use]
    pub fn is_sk_ecdsa_p256(&self) -> bool {
        matches!(self, Self::SkEcdsaSha2NistP256(_))
    }

    /// Is this key a FIDO/U2F ECDSA/NIST P-384 key?
    #[cfg(feature = "ecdsa")]
    #[must_use]
    pub fn is_sk_ecdsa_p384(&self) -> bool {
        matches!(self, Self::SkEcdsaSha2NistP384(_))
    }

    /// Is this key a FIDO/U2F Ed25519 key?
    #[must_use]
    pub fn is_sk_ed25519(&self) -> bool {
        matches!(self, Self::SkEd25519(_))
    }

    /// Is this a key with a custom algorithm?
    #[cfg(feature = "alloc")]
    #[must_use]
    pub fn is_other(&self) -> bool {
        matches!(self, Self::Other(_))
    }

    /// Is this a certificate?
    #[cfg(feature = "alloc")]
    #[must_use]
    pub fn is_certificate(&self) -> bool {
        matches!(self, Self::Certificate(_))
    }

    /// Decode [`KeyData`] after reading the algorithm identifier.
    ///
    /// # Errors
    /// - Returns [`Error::AlgorithmUnknown`] if the provided `algorithm` is unknown or unsupported
    ///   by this library.
    /// - Returns [`Error::Encoding`] in the event of an encoding error.
    pub fn decode_as(algorithm: Algorithm, reader: &mut Decoder<impl Reader>) -> Result<Self> {
        match algorithm {
            #[cfg(feature = "alloc")]
            Algorithm::Dsa => DsaPublicKey::decode(reader).map(Self::Dsa),
            #[cfg(feature = "ecdsa")]
            Algorithm::Ecdsa { curve } => match EcdsaPublicKey::decode(reader)? {
                key if key.curve() == curve => Ok(Self::Ecdsa(key)),
                _ => Err(Error::AlgorithmUnknown),
            },
            Algorithm::Ed25519 => Ed25519PublicKey::decode(reader).map(Self::Ed25519),
            #[cfg(feature = "alloc")]
            Algorithm::Rsa { .. } => RsaPublicKey::decode(reader).map(Self::Rsa),
            #[cfg(feature = "mldsa-standalone")]
            Algorithm::MlDsa44 | Algorithm::MlDsa65 | Algorithm::MlDsa87 => {
                match MlDsaPublicKey::decode(reader)? {
                    key if key.algorithm() == algorithm => Ok(Self::MlDsa(key)),
                    _ => Err(Error::AlgorithmUnknown),
                }
            }
            #[cfg(all(feature = "mldsa", feature = "ed25519"))]
            Algorithm::MlDsa44Ed25519 => {
                MlDsa44Ed25519PublicKey::decode(reader).map(Self::MlDsa44Ed25519)
            }
            #[cfg(all(feature = "mldsa", feature = "p384"))]
            Algorithm::MlDsa87P384 => MlDsa87P384PublicKey::decode(reader).map(Self::MlDsa87P384),
            #[cfg(feature = "ecdsa")]
            Algorithm::SkEcdsaSha2NistP256 => {
                SkEcdsaSha2NistP256::decode(reader).map(Self::SkEcdsaSha2NistP256)
            }
            #[cfg(feature = "ecdsa")]
            Algorithm::SkEcdsaSha2NistP384 => {
                SkEcdsaSha2NistP384::decode(reader).map(Self::SkEcdsaSha2NistP384)
            }
            Algorithm::SkEd25519 => SkEd25519::decode(reader).map(Self::SkEd25519),
            #[cfg(feature = "alloc")]
            Algorithm::Other(_) => OpaquePublicKey::decode_as(algorithm, reader).map(Self::Other),
            #[allow(unreachable_patterns)]
            _ => Err(Error::AlgorithmUnknown),
        }
    }

    /// Decode a certificate after reading its algorithm identifier.
    ///
    /// Pass the subject key algorithm returned by [`Algorithm::new_certificate`].
    ///
    /// # Errors
    /// Propagates errors from [`Certificate::decode_as`].
    #[cfg(feature = "alloc")]
    pub fn decode_as_certificate(
        algorithm: Algorithm,
        reader: &mut Decoder<impl Reader>,
    ) -> Result<Self> {
        Certificate::decode_as(algorithm, reader).map(|cert| Self::Certificate(Box::new(cert)))
    }

    /// Get the encoded length of this key data without a leading algorithm
    /// identifier.
    pub(crate) fn encoded_key_data_len(&self) -> encoding::Result<usize> {
        match self {
            #[cfg(feature = "alloc")]
            Self::Dsa(key) => key.encoded_len(),
            #[cfg(feature = "ecdsa")]
            Self::Ecdsa(key) => key.encoded_len(),
            Self::Ed25519(key) => key.encoded_len(),
            #[cfg(feature = "alloc")]
            Self::Rsa(key) => key.encoded_len(),
            #[cfg(feature = "mldsa-standalone")]
            Self::MlDsa(key) => key.encoded_len(),
            #[cfg(all(feature = "mldsa", feature = "ed25519"))]
            Self::MlDsa44Ed25519(key) => key.encoded_len(),
            #[cfg(all(feature = "mldsa", feature = "p384"))]
            Self::MlDsa87P384(key) => key.encoded_len(),
            #[cfg(feature = "ecdsa")]
            Self::SkEcdsaSha2NistP256(sk) => sk.encoded_len(),
            #[cfg(feature = "ecdsa")]
            Self::SkEcdsaSha2NistP384(sk) => sk.encoded_len(),
            Self::SkEd25519(sk) => sk.encoded_len(),
            #[cfg(feature = "alloc")]
            Self::Certificate(cert) => cert.encoded_len(),
            #[cfg(feature = "alloc")]
            Self::Other(other) => other.key.encoded_len(),
        }
    }

    /// Encode the key data without a leading algorithm identifier.
    pub(crate) fn encode_key_data(&self, writer: &mut impl Writer) -> encoding::Result<()> {
        match self {
            #[cfg(feature = "alloc")]
            Self::Dsa(key) => key.encode(writer),
            #[cfg(feature = "ecdsa")]
            Self::Ecdsa(key) => key.encode(writer),
            Self::Ed25519(key) => key.encode(writer),
            #[cfg(feature = "alloc")]
            Self::Rsa(key) => key.encode(writer),
            #[cfg(feature = "mldsa-standalone")]
            Self::MlDsa(key) => key.encode(writer),
            #[cfg(all(feature = "mldsa", feature = "ed25519"))]
            Self::MlDsa44Ed25519(key) => key.encode(writer),
            #[cfg(all(feature = "mldsa", feature = "p384"))]
            Self::MlDsa87P384(key) => key.encode(writer),
            #[cfg(feature = "ecdsa")]
            Self::SkEcdsaSha2NistP256(sk) => sk.encode(writer),
            #[cfg(feature = "ecdsa")]
            Self::SkEcdsaSha2NistP384(sk) => sk.encode(writer),
            Self::SkEd25519(sk) => sk.encode(writer),
            #[cfg(feature = "alloc")]
            Self::Certificate(cert) => cert.encode(writer),
            #[cfg(feature = "alloc")]
            Self::Other(other) => other.key.encode(writer),
        }
    }
}

impl Decode for KeyData {
    type Error = Error;

    fn decode(reader: &mut Decoder<impl Reader>) -> Result<Self> {
        let algorithm = Algorithm::decode(reader)?;
        #[cfg(feature = "alloc")]
        if let Some(subject) = algorithm.certificate_subject() {
            return Self::decode_as_certificate(subject, reader);
        }
        Self::decode_as(algorithm, reader)
    }
}

impl Encode for KeyData {
    fn encoded_len(&self) -> encoding::Result<usize> {
        #[cfg(feature = "alloc")]
        if self.is_certificate() {
            // Certificate encodes its own Algorithm
            return self.encoded_key_data_len();
        }

        [
            self.algorithm().encoded_len()?,
            self.encoded_key_data_len()?,
        ]
        .checked_sum()
    }

    fn encode(&self, writer: &mut impl Writer) -> encoding::Result<()> {
        #[cfg(feature = "alloc")]
        if self.is_certificate() {
            // Certificate encodes its own Algorithm
            return self.encode_key_data(writer);
        }

        self.algorithm().encode(writer)?;
        self.encode_key_data(writer)
    }
}

#[cfg(feature = "alloc")]
impl From<DsaPublicKey> for KeyData {
    fn from(public_key: DsaPublicKey) -> KeyData {
        Self::Dsa(public_key)
    }
}

#[cfg(feature = "ecdsa")]
impl From<EcdsaPublicKey> for KeyData {
    fn from(public_key: EcdsaPublicKey) -> KeyData {
        Self::Ecdsa(public_key)
    }
}

impl From<Ed25519PublicKey> for KeyData {
    fn from(public_key: Ed25519PublicKey) -> KeyData {
        Self::Ed25519(public_key)
    }
}

#[cfg(feature = "alloc")]
impl From<RsaPublicKey> for KeyData {
    fn from(public_key: RsaPublicKey) -> KeyData {
        Self::Rsa(public_key)
    }
}

#[cfg(feature = "mldsa-standalone")]
impl From<MlDsaPublicKey> for KeyData {
    fn from(public_key: MlDsaPublicKey) -> KeyData {
        Self::MlDsa(public_key)
    }
}

#[cfg(feature = "mldsa-standalone")]
impl From<&crate::private::MlDsaKeypair> for KeyData {
    fn from(keypair: &crate::private::MlDsaKeypair) -> KeyData {
        Self::MlDsa(keypair.into())
    }
}

#[cfg(all(feature = "mldsa", feature = "ed25519"))]
impl From<MlDsa44Ed25519PublicKey> for KeyData {
    fn from(public_key: MlDsa44Ed25519PublicKey) -> KeyData {
        Self::MlDsa44Ed25519(public_key)
    }
}

#[cfg(all(feature = "mldsa", feature = "p384"))]
impl From<MlDsa87P384PublicKey> for KeyData {
    fn from(public_key: MlDsa87P384PublicKey) -> KeyData {
        Self::MlDsa87P384(public_key)
    }
}

#[cfg(feature = "ecdsa")]
impl From<SkEcdsaSha2NistP256> for KeyData {
    fn from(public_key: SkEcdsaSha2NistP256) -> KeyData {
        Self::SkEcdsaSha2NistP256(public_key)
    }
}

#[cfg(feature = "ecdsa")]
impl From<SkEcdsaSha2NistP384> for KeyData {
    fn from(public_key: SkEcdsaSha2NistP384) -> KeyData {
        Self::SkEcdsaSha2NistP384(public_key)
    }
}

impl From<SkEd25519> for KeyData {
    fn from(public_key: SkEd25519) -> KeyData {
        Self::SkEd25519(public_key)
    }
}

#[cfg(feature = "alloc")]
impl From<Certificate> for KeyData {
    fn from(certificate: Certificate) -> KeyData {
        Self::Certificate(Box::new(certificate))
    }
}
