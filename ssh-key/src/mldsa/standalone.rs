//! Standalone ML-DSA keys and signatures from [draft-sfluhrer-ssh-mldsa-08].
//!
//! Sections 4 and 7 each specify an algorithm name followed by a single SSH
//! string. The string holds the FIPS 204 public key or signature directly.
//! Sections 6 and 8 require pure ML-DSA with an empty context, including when
//! the SSH message is itself a framed SSHSIG envelope.
//!
//! [draft-sfluhrer-ssh-mldsa-08]: https://www.ietf.org/archive/id/draft-sfluhrer-ssh-mldsa-08.html

use super::{PublicKeyBytes, derive_public_key};
use crate::{Algorithm, Error, Result, Signature};
use core::fmt;
use ctutils::{Choice, CtEq};
use encoding::{CheckedSum, Decode, Decoder, Encode, Reader, Writer};
use ml_dsa::{
    EncodedVerifyingKey, ExpandedSigningKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Seed,
};
use rand_core::{CryptoRng, TryCryptoRng};
use signature::{KeypairRef, RandomizedSigner, Signer, Verifier};
use zeroize::Zeroizing;

/// Standalone ML-DSA public key, stored in the FIPS 204 wire encoding.
///
/// Each parameter set has a distinct public key length. SSH decoding also
/// checks that the length agrees with the algorithm in the enclosing record.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct MlDsaPublicKey(EncodedKey);

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[cfg_attr(
    not(feature = "alloc"),
    allow(
        clippy::large_enum_variant,
        reason = "heapless ML-DSA keys must be stored inline"
    )
)]
enum EncodedKey {
    MlDsa44(PublicKeyBytes<MlDsa44>),
    MlDsa65(PublicKeyBytes<MlDsa65>),
    MlDsa87(PublicKeyBytes<MlDsa87>),
}

impl MlDsaPublicKey {
    /// Parse a raw FIPS 204 public key without its SSH string prefix.
    ///
    /// # Errors
    /// Returns an encoding error if the length matches no parameter set.
    pub fn new(bytes: &[u8]) -> Result<Self> {
        Self::decode_bytes(&mut Decoder::from_bytes(bytes)?)
    }

    /// Get the SSH algorithm for this key.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        match self.0 {
            EncodedKey::MlDsa44(_) => Algorithm::MlDsa44,
            EncodedKey::MlDsa65(_) => Algorithm::MlDsa65,
            EncodedKey::MlDsa87(_) => Algorithm::MlDsa87,
        }
    }

    /// Borrow the raw FIPS 204 public key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match &self.0 {
            EncodedKey::MlDsa44(pk) => pk.as_slice(),
            EncodedKey::MlDsa65(pk) => pk.as_slice(),
            EncodedKey::MlDsa87(pk) => pk.as_slice(),
        }
    }

    fn decode_bytes(reader: &mut Decoder<impl Reader>) -> Result<Self> {
        // Check the SSH string length before allocating any key storage.
        const PK44: usize = size_of::<EncodedVerifyingKey<MlDsa44>>();
        const PK65: usize = size_of::<EncodedVerifyingKey<MlDsa65>>();
        const PK87: usize = size_of::<EncodedVerifyingKey<MlDsa87>>();

        fn read<P: MlDsaParams>(reader: &mut Decoder<impl Reader>) -> Result<PublicKeyBytes<P>> {
            let mut key = PublicKeyBytes::<P>::default();
            reader.read(key.as_mut_slice())?;
            Ok(key)
        }

        Ok(Self(match reader.remaining_len() {
            PK44 => EncodedKey::MlDsa44(read::<MlDsa44>(reader)?),
            PK65 => EncodedKey::MlDsa65(read::<MlDsa65>(reader)?),
            PK87 => EncodedKey::MlDsa87(read::<MlDsa87>(reader)?),
            _ => return Err(encoding::Error::Length.into()),
        }))
    }
}

impl Decode for MlDsaPublicKey {
    type Error = Error;

    fn decode(reader: &mut Decoder<impl Reader>) -> Result<Self> {
        reader.read_prefixed(Self::decode_bytes)
    }
}

impl Encode for MlDsaPublicKey {
    fn encoded_len(&self) -> encoding::Result<usize> {
        self.as_bytes().encoded_len()
    }

    fn encode(&self, writer: &mut impl Writer) -> encoding::Result<()> {
        self.as_bytes().encode(writer)
    }
}

impl Verifier<Signature> for MlDsaPublicKey {
    fn verify(&self, msg: &[u8], signature: &Signature) -> signature::Result<()> {
        fn verify<P: MlDsaParams>(
            public: &EncodedVerifyingKey<P>,
            msg: &[u8],
            bytes: &[u8],
        ) -> signature::Result<()> {
            let sig = ml_dsa::Signature::<P>::try_from(bytes)?;
            ml_dsa::VerifyingKey::<P>::decode(public).verify(msg, &sig)
        }

        if self.algorithm() != signature.algorithm() {
            return Err(Error::Signature.into());
        }
        let bytes = signature.as_bytes();
        match &self.0 {
            EncodedKey::MlDsa44(pk) => verify::<MlDsa44>(pk, msg, bytes),
            EncodedKey::MlDsa65(pk) => verify::<MlDsa65>(pk, msg, bytes),
            EncodedKey::MlDsa87(pk) => verify::<MlDsa87>(pk, msg, bytes),
        }
    }
}

/// Standalone ML-DSA keypair with a 32-byte seed.
///
/// Section 5 of [draft-sfluhrer-ssh-mldsa-08] leaves private storage to the
/// implementation. Following [AsyncSSH], the OpenSSH private record contains
/// two SSH strings, the raw public key followed by the seed.
///
/// [draft-sfluhrer-ssh-mldsa-08]: https://www.ietf.org/archive/id/draft-sfluhrer-ssh-mldsa-08.html#section-5
/// [AsyncSSH]: https://github.com/ronf/asyncssh/commit/8f45f53c7b8f2d96858cdd3b60deb45de4f05f1e
#[derive(Clone)]
pub struct MlDsaKeypair {
    public: MlDsaPublicKey,
    seed: Zeroizing<Seed>,
}

impl MlDsaKeypair {
    /// Generate a fresh standalone ML-DSA keypair.
    ///
    /// # Errors
    /// Returns an error if the algorithm is not standalone ML-DSA.
    pub fn random<R: CryptoRng + ?Sized>(rng: &mut R, algorithm: Algorithm) -> Result<Self> {
        let mut seed = Zeroizing::new([0; 32]);
        rng.fill_bytes(&mut *seed);
        Self::from_seed(algorithm, &seed)
    }

    /// Derive the public key from a dedicated FIPS 204 seed. Never reuse a
    /// composite key's seed for a standalone key.
    ///
    /// # Errors
    /// Returns an error if the algorithm is not standalone ML-DSA.
    pub fn from_seed(algorithm: Algorithm, seed: &[u8; 32]) -> Result<Self> {
        let seed = Zeroizing::new(Seed::from(*seed));
        let public = MlDsaPublicKey(match algorithm {
            Algorithm::MlDsa44 => EncodedKey::MlDsa44(derive_public_key::<MlDsa44>(&seed)),
            Algorithm::MlDsa65 => EncodedKey::MlDsa65(derive_public_key::<MlDsa65>(&seed)),
            Algorithm::MlDsa87 => EncodedKey::MlDsa87(derive_public_key::<MlDsa87>(&seed)),
            _ => return Err(algorithm.unsupported_error()),
        });
        Ok(Self { public, seed })
    }

    /// Get the SSH algorithm for this keypair.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.public.algorithm()
    }

    /// Borrow the public key.
    #[must_use]
    pub fn public(&self) -> &MlDsaPublicKey {
        &self.public
    }

    /// Borrow the private seed.
    #[must_use]
    pub fn seed(&self) -> &Seed {
        &self.seed
    }

    // Expand the seed only for this signing operation. Both Signer and
    // RandomizedSigner in ml-dsa use the empty FIPS 204 context required by SSH.
    fn sign_with<P: MlDsaParams>(
        &self,
        sign: impl FnOnce(&ExpandedSigningKey<P>) -> signature::Result<ml_dsa::Signature<P>>,
    ) -> signature::Result<Signature> {
        let key = ml_dsa::SigningKey::<P>::from_seed(&self.seed);
        let bytes = sign(key.expanded_key())?.encode();
        Ok(Signature::new_with(self.algorithm(), bytes.len(), |out| {
            out.write(&bytes)
        })?)
    }
}

impl Signer<Signature> for MlDsaKeypair {
    fn try_sign(&self, msg: &[u8]) -> signature::Result<Signature> {
        match self.public.0 {
            EncodedKey::MlDsa44(_) => self.sign_with::<MlDsa44>(|sk| sk.try_sign(msg)),
            EncodedKey::MlDsa65(_) => self.sign_with::<MlDsa65>(|sk| sk.try_sign(msg)),
            EncodedKey::MlDsa87(_) => self.sign_with::<MlDsa87>(|sk| sk.try_sign(msg)),
        }
    }
}

impl RandomizedSigner<Signature> for MlDsaKeypair {
    fn try_sign_with_rng<R: TryCryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        msg: &[u8],
    ) -> signature::Result<Signature> {
        match self.public.0 {
            EncodedKey::MlDsa44(_) => {
                self.sign_with::<MlDsa44>(|sk| sk.try_sign_with_rng(rng, msg))
            }
            EncodedKey::MlDsa65(_) => {
                self.sign_with::<MlDsa65>(|sk| sk.try_sign_with_rng(rng, msg))
            }
            EncodedKey::MlDsa87(_) => {
                self.sign_with::<MlDsa87>(|sk| sk.try_sign_with_rng(rng, msg))
            }
        }
    }
}

impl Decode for MlDsaKeypair {
    type Error = Error;

    fn decode(reader: &mut Decoder<impl Reader>) -> Result<Self> {
        let public = MlDsaPublicKey::decode(reader)?;
        let mut seed = Zeroizing::new([0; 32]);
        let seed = reader.read_string_bytes(&mut *seed)?;
        let pair = Self::from_seed(public.algorithm(), seed.try_into()?)?;
        if pair.public != public {
            return Err(Error::PublicKey);
        }
        Ok(pair)
    }
}

impl Encode for MlDsaKeypair {
    fn encoded_len(&self) -> encoding::Result<usize> {
        [
            self.public.encoded_len()?,
            self.seed.as_slice().encoded_len()?,
        ]
        .checked_sum()
    }

    fn encode(&self, writer: &mut impl Writer) -> encoding::Result<()> {
        self.public.encode(writer)?;
        self.seed.as_slice().encode(writer)
    }
}

impl AsRef<MlDsaPublicKey> for MlDsaKeypair {
    fn as_ref(&self) -> &MlDsaPublicKey {
        self.public()
    }
}

impl KeypairRef for MlDsaKeypair {
    type VerifyingKey = MlDsaPublicKey;
}

impl From<MlDsaKeypair> for MlDsaPublicKey {
    fn from(keypair: MlDsaKeypair) -> Self {
        keypair.public
    }
}

impl From<&MlDsaKeypair> for MlDsaPublicKey {
    fn from(keypair: &MlDsaKeypair) -> Self {
        keypair.public.clone()
    }
}

impl CtEq for MlDsaKeypair {
    fn ct_eq(&self, other: &Self) -> Choice {
        Choice::from(u8::from(self.public == other.public))
            & self.seed.as_slice().ct_eq(other.seed.as_slice())
    }
}

impl PartialEq for MlDsaKeypair {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for MlDsaKeypair {}

impl fmt::Debug for MlDsaKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaKeypair")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}
