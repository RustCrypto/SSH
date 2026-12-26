// Format documentation:
// https://tartarus.org/~simon/putty-snapshots/htmldoc/AppendixC.html

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use argon2::Argon2;
use core::fmt::{Debug, Display};
use core::num::ParseIntError;
use core::str::FromStr;
use hex::FromHex;
use hmac::digest::KeyInit;
use hmac::{Hmac, Mac};
use sha1::{Digest, Sha1};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::private::KeypairData;
use crate::public::KeyData;
use crate::{Algorithm, Error, PublicKey};
use ctutils::CtEq;
use encoding::base64::{self, Base64, Encoding};
use encoding::{Decode, Decoder, Encode, Reader};

/// Maximum Argon2 memory cost in KiB (1 GiB).
// These are resource limits imposed by this crate, not limits of the PPK format.
const MAX_ARGON2_MEMORY: u32 = 1 << 20;

/// Maximum number of Argon2 passes.
const MAX_ARGON2_PASSES: u32 = 1 << 10;

/// Maximum Argon2 parallelism.
const MAX_ARGON2_PARALLELISM: u32 = 64;

#[derive(Debug)]
pub(crate) enum Kdf {
    Argon2 { kdf: Argon2<'static>, salt: Vec<u8> },
    PpkV2,
}

impl Kdf {
    pub(crate) fn new_v2() -> Self {
        Self::PpkV2
    }

    pub(crate) fn new_v3(algorithm: &str, ppk: &PpkWrapper) -> Result<Self, PpkParseError> {
        let argon_algorithm = match algorithm {
            "Argon2i" => Ok(argon2::Algorithm::Argon2i),
            "Argon2d" => Ok(argon2::Algorithm::Argon2d),
            "Argon2id" => Ok(argon2::Algorithm::Argon2id),
            _ => Err(PpkParseError::UnsupportedKdf),
        }?;

        let parse_int = |key: PpkKey| -> Result<u32, PpkParseError> {
            ppk.values
                .get(&key)
                .ok_or(PpkParseError::MissingValue(key))
                .and_then(|v| v.parse().map_err(PpkParseError::InvalidInteger))
        };

        let params = argon2::Params::new(
            parse_int(PpkKey::Argon2Memory)?,
            parse_int(PpkKey::Argon2Passes)?,
            parse_int(PpkKey::Argon2Parallelism)?,
            None,
        )
        .map_err(PpkParseError::Argon2)?;
        validate_argon2_params(&params)?;
        let argon = Argon2::new(argon_algorithm, argon2::Version::V0x13, params);

        let salt = Vec::from_hex(
            ppk.values
                .get(&PpkKey::Argon2Salt)
                .ok_or(PpkParseError::MissingValue(PpkKey::Argon2Salt))?,
        )
        .map_err(|_| PpkParseError::HexFormat)?;

        Ok(Self::Argon2 { kdf: argon, salt })
    }

    pub(crate) fn derive(&self, password: &[u8], output: &mut [u8]) -> Result<(), PpkParseError> {
        match self {
            Kdf::Argon2 { kdf, salt } => {
                validate_argon2_params(kdf.params())?;
                kdf.hash_password_into(password, salt, output)
                    .map_err(PpkParseError::Argon2)
            }
            Kdf::PpkV2 => Ok(()),
        }
    }
}

/// Check resource limits before accepting Argon2 parameters or deriving a key.
fn validate_argon2_params(params: &argon2::Params) -> Result<(), PpkParseError> {
    for (key, value, max) in [
        (PpkKey::Argon2Memory, params.m_cost(), MAX_ARGON2_MEMORY),
        (PpkKey::Argon2Passes, params.t_cost(), MAX_ARGON2_PASSES),
        (
            PpkKey::Argon2Parallelism,
            params.p_cost(),
            MAX_ARGON2_PARALLELISM,
        ),
    ] {
        if value > max {
            return Err(PpkParseError::ValueFormat(key));
        }
    }
    Ok(())
}

#[derive(Debug)]
pub(crate) enum Cipher {
    Aes256Cbc,
}

type Aes256CbcKey = [u8; 32];
type Aes256CbcIv = [u8; 16];
type HmacKey = Zeroizing<Vec<u8>>;

const PPK_V2_MAC_PREFIX: &str = "putty-private-key-file-mac-key";

impl Cipher {
    fn derive_aes_params(
        kdf: &Kdf,
        password: &str,
    ) -> Result<(Aes256CbcKey, Aes256CbcIv, HmacKey), Error> {
        match &kdf {
            Kdf::Argon2 { .. } => {
                let mut key_iv_mac = Zeroizing::new(vec![0; 80]);
                kdf.derive(password.as_bytes(), &mut key_iv_mac)?;
                let key = &key_iv_mac[..32];
                let iv = &key_iv_mac[32..48];
                let mac_key = &key_iv_mac[48..80];
                Ok((
                    #[allow(clippy::unwrap_used)] // const size
                    key.try_into().unwrap(),
                    #[allow(clippy::unwrap_used)] // const size
                    iv.try_into().unwrap(),
                    Zeroizing::new(mac_key.into()),
                ))
            }
            Kdf::PpkV2 => {
                // PuTTY manual, Appendix C.5.1. PPK v2 prefixes the passphrase
                // with a big-endian counter. Keep the two 20-byte SHA-1 outputs
                // in one fixed buffer so growing it cannot leave an old copy.
                let mut hashes = Zeroizing::new([0u8; 40]);
                for (counter, block) in (0u32..).zip(hashes.chunks_exact_mut(20)) {
                    let mut hash = Sha1::new();
                    hash.update(counter.to_be_bytes());
                    hash.update(password.as_bytes());
                    block.copy_from_slice(&hash.finalize());
                }

                // AES-256 takes all 20 bytes of the first digest and the
                // first 12 of the second. PPK v2 specifies an all-zero IV.
                #[allow(clippy::unwrap_used)] // known size
                let aes_key = hashes[..32].try_into().unwrap();
                let iv = [0; 16];

                let mac_key = Zeroizing::new(
                    {
                        let mut hash = Sha1::default();
                        hash.update(PPK_V2_MAC_PREFIX.as_bytes());
                        hash.update(password.as_bytes());
                        hash.finalize()
                    }
                    .to_vec(),
                );

                Ok((aes_key, iv, mac_key))
            }
        }
    }

    pub(crate) fn derive_mac_key(&self, kdf: &Kdf, password: &str) -> Result<HmacKey, Error> {
        Ok(Cipher::derive_aes_params(kdf, password)?.2)
    }

    pub(crate) fn decrypt(&self, buf: &mut [u8], kdf: &Kdf, password: &str) -> Result<(), Error> {
        let (key, iv, _) = Cipher::derive_aes_params(kdf, password)?;
        match self {
            Cipher::Aes256Cbc => cipher::Cipher::Aes256Cbc
                .decrypt(&key, &iv, buf, None)
                .map_err(Into::into),
        }
    }
}

#[derive(Debug)]
pub(crate) struct PpkEncryption {
    pub cipher: Cipher,
    pub kdf: Kdf,
    pub passphrase: Zeroizing<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PpkKey {
    Encryption,
    Comment,
    Mac,
    KeyDerivation,
    Argon2Memory,
    Argon2Passes,
    Argon2Parallelism,
    Argon2Salt,
}

impl TryFrom<&str> for PpkKey {
    type Error = ();

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value {
            "Encryption" => Ok(PpkKey::Encryption),
            "Comment" => Ok(PpkKey::Comment),
            "Private-MAC" => Ok(PpkKey::Mac),
            "Key-Derivation" => Ok(PpkKey::KeyDerivation),
            "Argon2-Memory" => Ok(PpkKey::Argon2Memory),
            "Argon2-Passes" => Ok(PpkKey::Argon2Passes),
            "Argon2-Parallelism" => Ok(PpkKey::Argon2Parallelism),
            "Argon2-Salt" => Ok(PpkKey::Argon2Salt),
            _ => Err(()),
        }
    }
}

pub(crate) struct PpkWrapper {
    pub version: u8,
    pub algorithm: Algorithm,
    pub public_key: Option<Vec<u8>>,
    pub private_key: Option<Zeroizing<Vec<u8>>>,
    pub values: BTreeMap<PpkKey, String>,
}

impl Debug for PpkWrapper {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PpkWrapper")
            .field("version", &self.version)
            .field("algorithm", &self.algorithm)
            .field("public_key", &self.public_key)
            .field("values", &self.values)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PpkParseError {
    Algorithm,
    Header,
    Syntax,
    ValueFormat(PpkKey),
    HexFormat,
    InvalidInteger(ParseIntError),
    IncorrectMac,
    UnknownKey,
    MissingValue(PpkKey),
    MissingPublicKey,
    MissingPrivateKey,
    Base64(base64::Error),
    Eof,
    UnsupportedFormatVersion(u8),
    UnsupportedEncryption,
    UnsupportedKdf,
    Argon2(argon2::Error),
    Encrypted,
}

impl Display for PpkParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Algorithm => write!(f, "invalid algorithm"),
            Self::Header => write!(f, "invalid header"),
            Self::Syntax => write!(f, "invalid syntax"),
            Self::ValueFormat(key) => {
                write!(f, "invalid value format for key {:?}", key)
            }
            Self::HexFormat => write!(f, "invalid hex format"),
            Self::InvalidInteger(err) => write!(f, "invalid integer: {}", err),
            Self::IncorrectMac => write!(f, "incorrect MAC"),
            Self::UnknownKey => write!(f, "unknown key"),
            Self::MissingValue(key) => write!(f, "missing value for key: {:?}", key),
            Self::MissingPublicKey => write!(f, "missing public key"),
            Self::MissingPrivateKey => write!(f, "missing private key"),
            Self::Base64(err) => write!(f, "base64 decode: {}", err),
            Self::Eof => write!(f, "unexpected end of file"),
            Self::UnsupportedFormatVersion(version) => {
                write!(f, "unsupported format version: {}", version)
            }
            Self::UnsupportedEncryption => {
                write!(f, "unsupported encryption mode")
            }
            Self::UnsupportedKdf => write!(f, "unsupported KDF"),
            Self::Argon2(err) => write!(f, "Argon2 error: {:?}", err),
            Self::Encrypted => write!(f, "private key is encrypted"),
        }
    }
}

impl From<PpkParseError> for Error {
    fn from(err: PpkParseError) -> Self {
        Error::Ppk(err)
    }
}

const PPK_HEADER_PREFIX: &str = "PuTTY-User-Key-File-";

impl TryFrom<&str> for PpkWrapper {
    type Error = PpkParseError;

    fn try_from(contents: &str) -> Result<Self, Self::Error> {
        let mut lines = contents.lines();
        let header = lines.next().ok_or(PpkParseError::Eof)?;
        let Some(header) = header.strip_prefix(PPK_HEADER_PREFIX) else {
            return Err(PpkParseError::Header);
        };

        let (header_version, header_algorithm) =
            header.split_once(": ").ok_or(PpkParseError::Header)?;

        let version = header_version.parse().map_err(|_| PpkParseError::Header)?;
        if version != 3 && version != 2 {
            return Err(PpkParseError::UnsupportedFormatVersion(version));
        }

        let algorithm =
            Algorithm::from_str(header_algorithm).map_err(|_| PpkParseError::Algorithm)?;
        let mut public_key = None;
        let mut private_key = None;

        let mut values = BTreeMap::new();
        while let Some(line) = lines.next() {
            let (key, value) = line.split_once(": ").ok_or(PpkParseError::Syntax)?;

            if key.ends_with("-Lines") {
                let n_lines: usize = value.parse().map_err(PpkParseError::InvalidInteger)?;

                // Unencrypted private lines already contain secret material.
                // Size the buffer from the actual input before copying any of
                // it. The lines are disjoint slices of the original string.
                let len = lines.clone().take(n_lines).map(str::len).sum();
                let mut content = Zeroizing::new(Vec::with_capacity(len));
                for _ in 0..n_lines {
                    let line = lines.next().ok_or(PpkParseError::Eof)?;
                    content.extend_from_slice(line.as_bytes());
                }

                let decoded = Base64::decode_in_place(&mut content)
                    .map_err(|e| PpkParseError::Base64(e.into()))?;

                match key {
                    "Public-Lines" => public_key = Some(decoded.to_vec()),
                    "Private-Lines" => {
                        let len = decoded.len();
                        content.truncate(len);
                        private_key = Some(content);
                    }
                    _ => return Err(PpkParseError::UnknownKey),
                }
            } else {
                let key = PpkKey::try_from(key).map_err(|_| PpkParseError::UnknownKey)?;

                values.insert(key, value.to_string());
            }
        }

        Ok(PpkWrapper {
            version,
            algorithm,
            public_key,
            private_key,
            values,
        })
    }
}

#[derive(Debug)]
pub(crate) struct PpkContainer {
    pub public_key: PublicKey,
    pub keypair_data: KeypairData,
}

impl PpkContainer {
    pub(crate) fn new(
        mut ppk: PpkWrapper,
        passphrase: Option<Zeroizing<String>>,
    ) -> Result<Self, Error> {
        let encryption = match ppk.values.get(&PpkKey::Encryption).map(String::as_str) {
            None | Some("none") => None,
            Some("aes256-cbc") => {
                let Some(passphrase) = passphrase else {
                    return Err(PpkParseError::Encrypted.into());
                };
                match ppk.version {
                    2 => Some(PpkEncryption {
                        kdf: Kdf::new_v2(),
                        cipher: Cipher::Aes256Cbc,
                        passphrase,
                    }),
                    3 => match ppk.values.get(&PpkKey::KeyDerivation).map(String::as_str) {
                        None => {
                            return Err(PpkParseError::MissingValue(PpkKey::KeyDerivation).into());
                        }
                        Some(kdf) => Some(PpkEncryption {
                            kdf: Kdf::new_v3(kdf, &ppk)?,
                            cipher: Cipher::Aes256Cbc,
                            passphrase,
                        }),
                    },
                    v => return Err(PpkParseError::UnsupportedFormatVersion(v).into()),
                }
            }
            Some(_) => return Err(PpkParseError::UnsupportedEncryption.into()),
        };

        let mac = Vec::from_hex(
            ppk.values
                .get(&PpkKey::Mac)
                .ok_or(PpkParseError::MissingValue(PpkKey::Mac))?,
        )
        .map_err(|_| PpkParseError::HexFormat)?;

        let comment = ppk.values.remove(&PpkKey::Comment);
        let public_key = ppk.public_key.ok_or(PpkParseError::MissingPublicKey)?;
        let mut private_key = ppk.private_key.ok_or(PpkParseError::MissingPrivateKey)?;

        if let Some(enc) = &encryption {
            enc.cipher
                .decrypt(&mut private_key, &enc.kdf, &enc.passphrase)?;
        }

        let mac_buffer = {
            let mut buf = Zeroizing::new(vec![]);
            ppk.algorithm.encode(&mut *buf)?;
            ppk.values
                .get(&PpkKey::Encryption)
                .map(String::as_bytes)
                .unwrap_or_default()
                .encode(&mut *buf)?;
            comment
                .as_ref()
                .map(String::as_bytes)
                .unwrap_or_default()
                .encode(&mut *buf)?;
            public_key.encode(&mut *buf)?;
            private_key.as_slice().encode(&mut *buf)?;
            buf
        };

        let hmac_key = match &encryption {
            None => match ppk.version {
                2 => {
                    let mut hash = Sha1::new();
                    hash.update(PPK_V2_MAC_PREFIX.as_bytes());
                    Zeroizing::new(hash.finalize().to_vec())
                }
                3 => HmacKey::default(),
                _ => unreachable!(),
            },
            Some(enc) => enc.cipher.derive_mac_key(&enc.kdf, &enc.passphrase)?,
        };

        let expected_mac = {
            #[allow(clippy::unwrap_used)] // const key length
            match ppk.version {
                3 => {
                    let mut hmac = Hmac::<Sha256>::new_from_slice(&hmac_key).unwrap();
                    hmac.update(&mac_buffer);
                    hmac.finalize().into_bytes().to_vec()
                }
                2 => {
                    let mut hmac = Hmac::<Sha1>::new_from_slice(&hmac_key).unwrap();
                    hmac.update(&mac_buffer);
                    hmac.finalize().into_bytes().to_vec()
                }
                _ => unreachable!(),
            }
        };

        if expected_mac.ct_ne(&mac).into() {
            return Err(Error::Ppk(PpkParseError::IncorrectMac));
        }

        let mut public_key = PublicKey::from_bytes(&public_key)?;
        let mut private_key_cursor = Decoder::from_bytes(&private_key)?;
        let keypair_data =
            decode_private_key_as(&mut private_key_cursor, public_key.clone(), ppk.algorithm)?;

        public_key.comment = comment.unwrap_or_default().into();

        Ok(PpkContainer {
            public_key,
            keypair_data,
        })
    }
}

fn decode_private_key_as(
    reader: &mut Decoder<impl Reader>,
    public: PublicKey,
    algorithm: Algorithm,
) -> Result<KeypairData, Error> {
    match (&algorithm, public.key_data()) {
        (Algorithm::Dsa, KeyData::Dsa(pk)) => {
            use crate::private::{DsaKeypair, DsaPrivateKey};

            Ok(KeypairData::Dsa(DsaKeypair::new(
                pk.clone(),
                DsaPrivateKey::decode(reader)?,
            )?))
        }

        #[cfg(feature = "rsa")]
        (Algorithm::Rsa { .. }, KeyData::Rsa(pk)) => {
            use crate::Mpint;
            use crate::private::{RsaKeypair, RsaPrivateKey};

            let d = Mpint::decode(reader)?;
            let p = Mpint::decode(reader)?;
            let q = Mpint::decode(reader)?;
            let iqmp = Mpint::decode(reader)?;
            let private = RsaPrivateKey::new(d, iqmp, p, q)?;
            Ok(KeypairData::Rsa(RsaKeypair::new(pk.clone(), private)?))
        }

        #[cfg(feature = "ed25519")]
        (Algorithm::Ed25519, KeyData::Ed25519(pk)) => {
            use crate::private::{Ed25519Keypair, Ed25519PrivateKey};

            let mut buf = Zeroizing::new([0u8; Ed25519PrivateKey::BYTE_SIZE]);
            reader.read_prefixed(|reader| reader.read(buf.as_mut()))?;

            let private = Ed25519PrivateKey::from_bytes(&buf);
            Ok(KeypairData::Ed25519(Ed25519Keypair::new(*pk, private)?))
        }

        #[cfg(any(feature = "p256", feature = "p384", feature = "p521"))]
        (Algorithm::Ecdsa { curve }, KeyData::Ecdsa(public)) => {
            use crate::{EcdsaCurve, private::EcdsaKeypair};

            // PPK import requires the backend for the selected curve.
            let enabled = match curve {
                EcdsaCurve::NistP256 => cfg!(feature = "p256"),
                EcdsaCurve::NistP384 => cfg!(feature = "p384"),
                EcdsaCurve::NistP521 => cfg!(feature = "p521"),
            };
            if !enabled || public.curve() != *curve {
                return Err(Error::Crypto);
            }

            Ok(EcdsaKeypair::decode_private(*public, reader)?.into())
        }
        _ => Err(algorithm.unsupported_error()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "ed25519")]
    use crate::private::Ed25519PrivateKey;

    #[test]
    fn ppk_import_errors() {
        use crate::PrivateKey;

        // Exercise errors before decryption and after the MAC input has
        // been assembled. Neither path should produce a private key.
        let import = |text: &str| PrivateKey::from_ppk(text, Some("wrong".into()));
        assert_eq!(import("invalid"), Err(PpkParseError::Header.into()));
        for encoded in [
            include_str!("../tests/examples/id_rsa_3072_enc.ppk2"),
            include_str!("../tests/examples/id_ed25519_enc.ppk"),
        ] {
            assert_eq!(import(encoded), Err(PpkParseError::IncorrectMac.into()));
        }
    }

    #[test]
    fn argon2_params_boundaries() {
        let mut ppk =
            PpkWrapper::try_from(include_str!("../tests/examples/id_ed25519_enc.ppk")).unwrap();

        for (key, min, max) in [
            (PpkKey::Argon2Memory, 8, MAX_ARGON2_MEMORY),
            (PpkKey::Argon2Passes, 1, MAX_ARGON2_PASSES),
            (PpkKey::Argon2Parallelism, 1, MAX_ARGON2_PARALLELISM),
        ] {
            let original = ppk.values[&key].clone();
            for (value, valid) in [
                (min - 1, false),
                (min, true),
                (max, true),
                (max + 1, false),
                (u32::MAX, false),
            ] {
                ppk.values.insert(key, value.to_string());
                for algorithm in ["Argon2d", "Argon2i", "Argon2id"] {
                    // Constructing a KDF checks the boundaries without allocating its memory
                    // or performing expensive key derivation at the accepted upper limits.
                    assert_eq!(
                        Kdf::new_v3(algorithm, &ppk).is_ok(),
                        valid,
                        "{algorithm}, {key:?}: {value}"
                    );
                }
            }
            ppk.values.insert(key, original);
        }
    }

    #[test]
    fn derive_rejects_excessive_argon2_params() {
        for (key, memory, passes, parallelism) in [
            (PpkKey::Argon2Memory, MAX_ARGON2_MEMORY + 1, 1, 1),
            (PpkKey::Argon2Passes, 8, MAX_ARGON2_PASSES + 1, 1),
            (
                PpkKey::Argon2Parallelism,
                8 * (MAX_ARGON2_PARALLELISM + 1),
                1,
                MAX_ARGON2_PARALLELISM + 1,
            ),
        ] {
            let params = argon2::Params::new(memory, passes, parallelism, None).unwrap();
            let kdf = Kdf::Argon2 {
                kdf: Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params),
                // Invalid salt distinguishes the resource check from Argon2's own validation.
                salt: Vec::new(),
            };
            let mut output = [0xa5; 80];
            assert_eq!(
                kdf.derive(b"password", &mut output),
                Err(PpkParseError::ValueFormat(key))
            );
            assert_eq!(output, [0xa5; 80]);
        }
    }

    #[test]
    #[cfg(feature = "p256")]
    fn ecdsa_rejects_mismatched_components() {
        let public =
            PublicKey::from_openssh(include_str!("../tests/examples/id_ecdsa_p256.pub")).unwrap();
        let algorithm = public.algorithm();
        let mut encoded = Vec::new();
        crate::private::EcdsaPrivateKey::<32>::from([42; 32])
            .encode(&mut encoded)
            .unwrap();
        assert_eq!(
            decode_private_key_as(
                &mut Decoder::from_bytes(&encoded).unwrap(),
                public,
                algorithm,
            ),
            Err(Error::PublicKey)
        );
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn ed25519_rejects_mismatched_components() {
        let private = Ed25519PrivateKey::from_bytes(&[42; 32]);
        let public = crate::public::Ed25519PublicKey::from(&private);
        let mut encoded = Vec::new();
        [7u8; 32].as_slice().encode(&mut encoded).unwrap();
        assert_eq!(
            decode_private_key_as(
                &mut Decoder::from_bytes(&encoded).unwrap(),
                PublicKey::new(public.into(), ""),
                Algorithm::Ed25519,
            ),
            Err(Error::Crypto)
        );
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn ed25519_seed_is_not_an_mpint() {
        // Cover both a set sign bit and leading zeros that mpint decoding would strip.
        for first in [0, 0x7f, 0x80, 0xff] {
            let mut bytes = [0x42; Ed25519PrivateKey::BYTE_SIZE];
            bytes[0] = first;
            let private = Ed25519PrivateKey::from_bytes(&bytes);
            let public = crate::public::Ed25519PublicKey::from(&private);
            let mut encoded = Vec::new();
            bytes.as_slice().encode(&mut encoded).unwrap();
            let key = decode_private_key_as(
                &mut Decoder::from_bytes(&encoded).unwrap(),
                PublicKey::new(public.into(), ""),
                Algorithm::Ed25519,
            )
            .unwrap();
            assert_eq!(key.ed25519().unwrap().private().as_ref(), &bytes);
        }
    }
}
