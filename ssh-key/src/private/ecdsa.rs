//! Elliptic Curve Digital Signature Algorithm (ECDSA) private keys.

use crate::{Algorithm, EcdsaCurve, Error, Result, public::EcdsaPublicKey};
use core::fmt;
use ctutils::{Choice, CtEq};
use encoding::{CheckedSum, Decode, Decoder, Encode, MpintRef, Reader, Writer};
use signature::KeypairRef;
use zeroize::Zeroize;

#[cfg(feature = "rand_core")]
use rand_core::CryptoRng;

#[cfg(all(
    feature = "rand_core",
    any(feature = "p256", feature = "p384", feature = "p521")
))]
use crate::Generate;

/// Elliptic Curve Digital Signature Algorithm (ECDSA) private key.
#[derive(Clone)]
pub struct EcdsaPrivateKey<const SIZE: usize> {
    /// Byte array containing serialized big endian private scalar.
    bytes: [u8; SIZE],
}

impl<const SIZE: usize> EcdsaPrivateKey<SIZE> {
    /// Minimum allowed size of a private scalar for ECDSA: 192-bits.
    // NOTE: this matches `elliptic_curve::SecretKey::MIN_SIZE` while avoiding a hard dependency
    pub const MIN_SIZE: usize = 24;

    /// Borrow the inner byte array as a slice.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.bytes.as_ref()
    }

    /// Convert to the inner byte array.
    #[must_use]
    pub fn into_bytes(self) -> [u8; SIZE] {
        self.bytes
    }
}

impl<const SIZE: usize> Decode for EcdsaPrivateKey<SIZE> {
    type Error = Error;

    fn decode(reader: &mut Decoder<impl Reader>) -> Result<Self> {
        reader.read_prefixed(|reader| {
            // Bound the wire length before stripping any leading zeros.
            match reader.remaining_len().checked_sub(1) {
                Some(len) if len <= SIZE => (),
                _ => return Err(encoding::Error::Length.into()),
            }

            let mut first = u8::decode(reader)?;
            if first >= 0x80 {
                return Err(Error::FormatEncoding);
            }

            // Accept redundant leading zeros
            while first == 0 {
                if reader.is_finished() {
                    return Err(encoding::Error::Length.into());
                }
                first = u8::decode(reader)?;
            }

            let len = reader
                .remaining_len()
                .checked_add(1)
                .ok_or(encoding::Error::Length)?;

            if len < Self::MIN_SIZE || len > SIZE {
                return Err(encoding::Error::Length.into());
            }

            // Add leading zeros if the encoded key is smaller than `SIZE`.
            // The resulting value is big endian and needs leading zero padding.
            let leading_zeros = SIZE.checked_sub(len).ok_or(encoding::Error::Length)?;

            let mut bytes = [0u8; SIZE];
            let (first_byte, remaining) = bytes[leading_zeros..]
                .split_first_mut()
                .ok_or(encoding::Error::Length)?;

            *first_byte = first;
            reader.read(remaining)?;
            Ok(Self { bytes })
        })
    }
}

/// Encodes the scalar as a minimal `mpint` ([RFC 4251 Section 5]).
///
/// [RFC 4251 Section 5]: https://datatracker.ietf.org/doc/html/rfc4251#section-5
impl<const SIZE: usize> Encode for EcdsaPrivateKey<SIZE> {
    fn encoded_len(&self) -> encoding::Result<usize> {
        MpintRef::from_bytes(&self.bytes)?.encoded_len()
    }

    fn encode(&self, writer: &mut impl Writer) -> encoding::Result<()> {
        MpintRef::from_bytes(&self.bytes)?.encode(writer)
    }
}

impl<const SIZE: usize> From<[u8; SIZE]> for EcdsaPrivateKey<SIZE> {
    fn from(bytes: [u8; SIZE]) -> Self {
        Self { bytes }
    }
}

impl<const SIZE: usize> AsRef<[u8; SIZE]> for EcdsaPrivateKey<SIZE> {
    fn as_ref(&self) -> &[u8; SIZE] {
        &self.bytes
    }
}

impl<const SIZE: usize> CtEq for EcdsaPrivateKey<SIZE> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.as_ref().ct_eq(other.as_ref())
    }
}

impl<const SIZE: usize> PartialEq for EcdsaPrivateKey<SIZE> {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl<const SIZE: usize> Eq for EcdsaPrivateKey<SIZE> {}

impl<const SIZE: usize> fmt::Debug for EcdsaPrivateKey<SIZE> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcdsaPrivateKey").finish_non_exhaustive()
    }
}

impl<const SIZE: usize> Drop for EcdsaPrivateKey<SIZE> {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

#[cfg(feature = "p256")]
impl From<p256::SecretKey> for EcdsaPrivateKey<32> {
    fn from(sk: p256::SecretKey) -> EcdsaPrivateKey<32> {
        EcdsaPrivateKey {
            bytes: sk.to_bytes().into(),
        }
    }
}

#[cfg(feature = "p384")]
impl From<p384::SecretKey> for EcdsaPrivateKey<48> {
    fn from(sk: p384::SecretKey) -> EcdsaPrivateKey<48> {
        EcdsaPrivateKey {
            bytes: sk.to_bytes().into(),
        }
    }
}

#[cfg(feature = "p521")]
impl From<p521::SecretKey> for EcdsaPrivateKey<66> {
    fn from(sk: p521::SecretKey) -> EcdsaPrivateKey<66> {
        // TODO(tarcieri): clean this up when migrating to hybrid-array
        let mut bytes = [0u8; 66];
        bytes.copy_from_slice(&sk.to_bytes());
        EcdsaPrivateKey { bytes }
    }
}

/// ECDSA keypair. The public key determines the curve and the width of the private scalar.
///
/// Use [`Self::public`] to match on the curve, and [`Self::private_key_bytes`] to
/// borrow the corresponding fixed-width, big-endian scalar.
#[derive(Clone, Debug)]
pub struct EcdsaKeypair {
    public: EcdsaPublicKey,
    private: Scalar,
}

/// Keep each scalar in its native width so signing and encoding use the
/// same representation as standalone ECDSA private keys.
#[derive(Clone, Debug)]
enum Scalar {
    NistP256(EcdsaPrivateKey<32>),
    NistP384(EcdsaPrivateKey<48>),
    NistP521(EcdsaPrivateKey<66>),
}

impl EcdsaKeypair {
    /// Construct a keypair from a SEC1 public key and a fixed-width, big-endian scalar.
    ///
    /// With the corresponding curve feature enabled, check that the public
    /// point is the one derived from the scalar. Parsing-only builds preserve
    /// both components without performing curve arithmetic.
    ///
    /// # Errors
    /// Returns an error if the scalar has the wrong width or a curve check fails.
    pub fn new(public: EcdsaPublicKey, private: &[u8]) -> Result<Self> {
        let private = match public.curve() {
            EcdsaCurve::NistP256 => Scalar::NistP256(EcdsaPrivateKey {
                bytes: private.try_into()?,
            }),
            EcdsaCurve::NistP384 => Scalar::NistP384(EcdsaPrivateKey {
                bytes: private.try_into()?,
            }),
            EcdsaCurve::NistP521 => Scalar::NistP521(EcdsaPrivateKey {
                bytes: private.try_into()?,
            }),
        };
        Self::from_parts(public, private)
    }

    /// OpenSSH and PuTTY both store the private scalar as an SSH mpint.
    pub(crate) fn decode_private(
        public: EcdsaPublicKey,
        reader: &mut Decoder<impl Reader>,
    ) -> Result<Self> {
        let private = match public.curve() {
            EcdsaCurve::NistP256 => Scalar::NistP256(Decode::decode(reader)?),
            EcdsaCurve::NistP384 => Scalar::NistP384(Decode::decode(reader)?),
            EcdsaCurve::NistP521 => Scalar::NistP521(Decode::decode(reader)?),
        };
        Self::from_parts(public, private)
    }

    fn from_parts(public: EcdsaPublicKey, private: Scalar) -> Result<Self> {
        let pair = Self { public, private };

        // ValidatePublicKey derives the point with the supplied SEC1 compression
        // setting, so both encodings round-trip without changing the public key.
        #[cfg(any(feature = "p256", feature = "p384", feature = "p521"))]
        match &pair.public {
            #[cfg(feature = "p256")]
            EcdsaPublicKey::NistP256(point) => {
                use p256::elliptic_curve::sec1::ValidatePublicKey;

                let secret = p256::SecretKey::from_slice(pair.private_key_bytes())
                    .map_err(|_| Error::Crypto)?;
                p256::NistP256::validate_public_key(&secret, point)
                    .map_err(|_| Error::PublicKey)?;
            }
            #[cfg(feature = "p384")]
            EcdsaPublicKey::NistP384(point) => {
                use p384::elliptic_curve::sec1::ValidatePublicKey;

                let secret = p384::SecretKey::from_slice(pair.private_key_bytes())
                    .map_err(|_| Error::Crypto)?;
                p384::NistP384::validate_public_key(&secret, point)
                    .map_err(|_| Error::PublicKey)?;
            }
            #[cfg(feature = "p521")]
            EcdsaPublicKey::NistP521(point) => {
                use p521::elliptic_curve::sec1::ValidatePublicKey;

                let secret = p521::SecretKey::from_slice(pair.private_key_bytes())
                    .map_err(|_| Error::Crypto)?;
                p521::NistP521::validate_public_key(&secret, point)
                    .map_err(|_| Error::PublicKey)?;
            }
            #[cfg(not(all(feature = "p256", feature = "p384", feature = "p521")))]
            _ => (),
        }
        Ok(pair)
    }

    /// Generate a random ECDSA keypair for the given curve.
    ///
    /// # Errors
    /// Returns [`Error::AlgorithmUnsupported`] if the curve feature is disabled.
    #[cfg(feature = "rand_core")]
    #[allow(unused_variables)]
    pub fn random<R: CryptoRng + ?Sized>(rng: &mut R, curve: EcdsaCurve) -> Result<Self> {
        match curve {
            #[cfg(feature = "p256")]
            EcdsaCurve::NistP256 => {
                let private = p256::SecretKey::generate_from_rng(rng);
                Ok(Self {
                    public: EcdsaPublicKey::NistP256(private.public_key().into()),
                    private: Scalar::NistP256(private.into()),
                })
            }
            #[cfg(feature = "p384")]
            EcdsaCurve::NistP384 => {
                let private = p384::SecretKey::generate_from_rng(rng);
                Ok(Self {
                    public: EcdsaPublicKey::NistP384(private.public_key().into()),
                    private: Scalar::NistP384(private.into()),
                })
            }
            #[cfg(feature = "p521")]
            EcdsaCurve::NistP521 => {
                let private = p521::SecretKey::generate_from_rng(rng);
                Ok(Self {
                    public: EcdsaPublicKey::NistP521(private.public_key().into()),
                    private: Scalar::NistP521(private.into()),
                })
            }
            #[cfg(not(all(feature = "p256", feature = "p384", feature = "p521")))]
            _ => Err(Error::AlgorithmUnsupported {
                algorithm: curve.into(),
            }),
        }
    }

    /// Get the SSH algorithm for this keypair.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.public.algorithm()
    }

    /// Get the curve for this keypair.
    #[must_use]
    pub fn curve(&self) -> EcdsaCurve {
        self.public.curve()
    }

    /// Borrow the public key.
    #[must_use]
    pub fn public(&self) -> &EcdsaPublicKey {
        &self.public
    }

    /// Borrow the SEC1 encoding of the public key.
    #[must_use]
    pub fn public_key_bytes(&self) -> &[u8] {
        self.public.as_sec1_bytes()
    }

    /// Borrow the fixed-width, big-endian private scalar.
    #[must_use]
    pub fn private_key_bytes(&self) -> &[u8] {
        match &self.private {
            Scalar::NistP256(private) => private.as_slice(),
            Scalar::NistP384(private) => private.as_slice(),
            Scalar::NistP521(private) => private.as_slice(),
        }
    }
}

impl AsRef<EcdsaPublicKey> for EcdsaKeypair {
    fn as_ref(&self) -> &EcdsaPublicKey {
        self.public()
    }
}

impl KeypairRef for EcdsaKeypair {
    type VerifyingKey = EcdsaPublicKey;
}

impl CtEq for EcdsaKeypair {
    fn ct_eq(&self, other: &Self) -> Choice {
        Choice::from(u8::from(self.public == other.public))
            & self.private_key_bytes().ct_eq(other.private_key_bytes())
    }
}

impl Eq for EcdsaKeypair {}

impl PartialEq for EcdsaKeypair {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Decode for EcdsaKeypair {
    type Error = Error;

    fn decode(reader: &mut Decoder<impl Reader>) -> Result<Self> {
        Self::decode_private(EcdsaPublicKey::decode(reader)?, reader)
    }
}

impl Encode for EcdsaKeypair {
    fn encoded_len(&self) -> encoding::Result<usize> {
        [
            self.public.encoded_len()?,
            MpintRef::from_bytes(self.private_key_bytes())?.encoded_len()?,
        ]
        .checked_sum()
    }

    fn encode(&self, writer: &mut impl Writer) -> encoding::Result<()> {
        self.public.encode(writer)?;
        MpintRef::from_bytes(self.private_key_bytes())?.encode(writer)
    }
}

impl From<EcdsaKeypair> for EcdsaPublicKey {
    fn from(keypair: EcdsaKeypair) -> EcdsaPublicKey {
        keypair.public
    }
}

impl From<&EcdsaKeypair> for EcdsaPublicKey {
    fn from(keypair: &EcdsaKeypair) -> EcdsaPublicKey {
        keypair.public
    }
}

#[cfg(all(
    any(feature = "alloc", feature = "mldsa"),
    any(feature = "p256", feature = "p384", feature = "p521")
))]
impl signature::Signer<crate::Signature> for EcdsaKeypair {
    fn try_sign(&self, message: &[u8]) -> signature::Result<crate::Signature> {
        match &self.private {
            #[cfg(feature = "p256")]
            Scalar::NistP256(private) => private.try_sign(message),
            #[cfg(feature = "p384")]
            Scalar::NistP384(private) => private.try_sign(message),
            #[cfg(feature = "p521")]
            Scalar::NistP521(private) => private.try_sign(message),
            #[cfg(not(all(feature = "p256", feature = "p384", feature = "p521")))]
            _ => Err(self.algorithm().unsupported_error().into()),
        }
    }
}
