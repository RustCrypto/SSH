//! Algorithm support.

#[cfg(feature = "alloc")]
mod name;

use crate::{Error, Result};
use core::{fmt, str};
use encoding::{Label, LabelError, digest::Digest};

#[cfg(feature = "alloc")]
use alloc::{borrow::ToOwned, string::String};

#[cfg(all(feature = "alloc", feature = "sha2"))]
use alloc::vec::Vec;

#[cfg(feature = "sha2")]
use sha2::{Sha256, Sha512};

#[cfg(feature = "alloc")]
pub use name::AlgorithmName;

/// bcrypt-pbkdf
const BCRYPT: &str = "bcrypt";

/// OpenSSH certificate for DSA public key
const CERT_DSA: &str = "ssh-dss-cert-v01@openssh.com";

/// OpenSSH certificate for ECDSA (NIST P-256) public key
const CERT_ECDSA_SHA2_P256: &str = "ecdsa-sha2-nistp256-cert-v01@openssh.com";

/// OpenSSH certificate for ECDSA (NIST P-384) public key
const CERT_ECDSA_SHA2_P384: &str = "ecdsa-sha2-nistp384-cert-v01@openssh.com";

/// OpenSSH certificate for ECDSA (NIST P-521) public key
const CERT_ECDSA_SHA2_P521: &str = "ecdsa-sha2-nistp521-cert-v01@openssh.com";

/// OpenSSH certificate for Ed25519 public key
const CERT_ED25519: &str = "ssh-ed25519-cert-v01@openssh.com";

/// OpenSSH certificate with RSA public key
const CERT_RSA: &str = "ssh-rsa-cert-v01@openssh.com";

/// OpenSSH certificate with RSA + SHA-256 as described in RFC8332 § 3
const CERT_RSA_SHA2_256: &str = "rsa-sha2-256-cert-v01@openssh.com";

/// OpenSSH certificate with RSA + SHA-512 as described in RFC8332 § 3
const CERT_RSA_SHA2_512: &str = "rsa-sha2-512-cert-v01@openssh.com";

/// OpenSSH certificate for ECDSA (NIST P-256) U2F/FIDO security key
const CERT_SK_ECDSA_SHA2_P256: &str = "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com";

/// OpenSSH certificate for ECDSA (NIST P-384) U2F/FIDO security key
const CERT_SK_ECDSA_SHA2_P384: &str = "sk-ecdsa-sha2-nistp384-cert-v01@openssh.com";

/// OpenSSH certificate for Ed25519 U2F/FIDO security key
const CERT_SK_SSH_ED25519: &str = "sk-ssh-ed25519-cert-v01@openssh.com";

// The standalone ML-DSA draft specifies public keys and signatures. For
// certificates, use the vendor names defined by golang.org/x/crypto/ssh.
#[cfg(feature = "mldsa-standalone")]
const CERT_MLDSA44: &str = "ssh-mldsa-44-cert-v01@golang.org";
#[cfg(feature = "mldsa-standalone")]
const CERT_MLDSA65: &str = "ssh-mldsa-65-cert-v01@golang.org";
#[cfg(feature = "mldsa-standalone")]
const CERT_MLDSA87: &str = "ssh-mldsa-87-cert-v01@golang.org";

/// OpenSSH certificate for MLDSA44-Ed25519 composite public key
#[cfg(all(feature = "mldsa", feature = "ed25519"))]
const CERT_MLDSA44_ED25519: &str = "ssh-mldsa44-ed25519-cert";

/// SSH certificate for MLDSA87-P384 composite public key
#[cfg(all(feature = "mldsa", feature = "p384"))]
const CERT_MLDSA87_P384: &str = "ssh-mldsa87-p384-cert";

/// ECDSA with SHA-256 + NIST P-256
const ECDSA_SHA2_P256: &str = "ecdsa-sha2-nistp256";

/// ECDSA with SHA-256 + NIST P-384
const ECDSA_SHA2_P384: &str = "ecdsa-sha2-nistp384";

/// ECDSA with SHA-256 + NIST P-521
const ECDSA_SHA2_P521: &str = "ecdsa-sha2-nistp521";

/// None
const NONE: &str = "none";

/// RSA with SHA-256 as described in RFC8332 § 3
const RSA_SHA2_256: &str = "rsa-sha2-256";

/// RSA with SHA-512 as described in RFC8332 § 3
const RSA_SHA2_512: &str = "rsa-sha2-512";

/// SHA-256 hash function
const SHA256: &str = "sha256";

/// SHA-512 hash function
const SHA512: &str = "sha512";

/// Digital Signature Algorithm
const SSH_DSA: &str = "ssh-dss";

/// Ed25519
const SSH_ED25519: &str = "ssh-ed25519";

/// RSA
const SSH_RSA: &str = "ssh-rsa";

/// U2F/FIDO security key with ECDSA/NIST P-256
const SK_ECDSA_SHA2_P256: &str = "sk-ecdsa-sha2-nistp256@openssh.com";

/// U2F/FIDO security key with ECDSA/NIST P-384
const SK_ECDSA_SHA2_P384: &str = "sk-ecdsa-sha2-nistp384@openssh.com";

/// U2F/FIDO security key with Ed25519
const SK_SSH_ED25519: &str = "sk-ssh-ed25519@openssh.com";

// Standalone ML-DSA algorithms from draft-sfluhrer-ssh-mldsa-08, section 3.
#[cfg(feature = "mldsa-standalone")]
const SSH_MLDSA44: &str = "ssh-mldsa-44";
#[cfg(feature = "mldsa-standalone")]
const SSH_MLDSA65: &str = "ssh-mldsa-65";
#[cfg(feature = "mldsa-standalone")]
const SSH_MLDSA87: &str = "ssh-mldsa-87";

/// MLDSA44-Ed25519-SHA512 composite signature algorithm
#[cfg(all(feature = "mldsa", feature = "ed25519"))]
const SSH_MLDSA44_ED25519: &str = "ssh-mldsa44-ed25519";

/// MLDSA87-P384-SHA512 composite signature algorithm
#[cfg(all(feature = "mldsa", feature = "p384"))]
const SSH_MLDSA87_P384: &str = "ssh-mldsa87-p384";

/// SSH key algorithms, i.e. digital signature algorithms used with SSH private/public keys.
#[derive(Clone, Debug, Default, Eq, Hash, PartialEq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Algorithm {
    /// Digital Signature Algorithm
    Dsa,

    /// Elliptic Curve Digital Signature Algorithm
    Ecdsa {
        /// Elliptic curve with which to instantiate ECDSA.
        curve: EcdsaCurve,
    },

    /// Ed25519
    #[default]
    Ed25519,

    /// RSA
    Rsa {
        /// Hash function to use with RSASSA-PKCS#1v15 signatures as specified
        /// using [RFC8332] algorithm identifiers.
        ///
        /// If `hash` is set to `None`, then `ssh-rsa` is used as the algorithm
        /// name.
        ///
        /// [RFC8332]: https://datatracker.ietf.org/doc/html/rfc8332
        hash: Option<HashAlg>,
    },

    /// FIDO/U2F key with ECDSA/NIST-P256 + SHA-256
    SkEcdsaSha2NistP256,

    /// FIDO/U2F key with ECDSA/NIST-P384 + SHA-384
    SkEcdsaSha2NistP384,

    /// FIDO/U2F key with Ed25519
    SkEd25519,

    /// Standalone ML-DSA-44.
    #[cfg(feature = "mldsa-standalone")]
    MlDsa44,

    /// Standalone ML-DSA-65.
    #[cfg(feature = "mldsa-standalone")]
    MlDsa65,

    /// Standalone ML-DSA-87.
    #[cfg(feature = "mldsa-standalone")]
    MlDsa87,

    /// MLDSA44-Ed25519-SHA512 composite signature algorithm.
    #[cfg(all(feature = "mldsa", feature = "ed25519"))]
    MlDsa44Ed25519,

    /// MLDSA87-P384-SHA512 composite signature algorithm.
    #[cfg(all(feature = "mldsa", feature = "p384"))]
    MlDsa87P384,

    /// Other
    #[cfg(feature = "alloc")]
    Other(AlgorithmName),
}

impl Algorithm {
    /// Decode algorithm from the given string identifier.
    ///
    /// # Supported algorithms
    /// - `ecdsa-sha2-nistp256`
    /// - `ecdsa-sha2-nistp384`
    /// - `ecdsa-sha2-nistp521`
    /// - `ssh-dss`
    /// - `ssh-ed25519`
    /// - `ssh-rsa`
    /// - `sk-ecdsa-sha2-nistp256@openssh.com` (FIDO/U2F key)
    /// - `sk-ecdsa-sha2-nistp384@openssh.com` (FIDO/U2F key)
    /// - `sk-ssh-ed25519@openssh.com` (FIDO/U2F key)
    /// - `ssh-mldsa-44`
    /// - `ssh-mldsa-65`
    /// - `ssh-mldsa-87`
    /// - `ssh-mldsa44-ed25519`
    /// - `ssh-mldsa87-p384`
    ///
    /// With `alloc`, valid custom algorithm names map to `Algorithm::Other`.
    ///
    /// # Errors
    /// Returns [`Error::Encoding`] for an invalid name or an unknown name without `alloc`.
    pub fn new(id: &str) -> Result<Self> {
        Ok(id.parse()?)
    }

    /// Decode algorithm from the given string identifier as used by the OpenSSH certificate format.
    ///
    /// Standalone ML-DSA uses the `-cert-v01@golang.org` suffix.
    /// See [draft-ietf-sshm-cert] for more information.
    ///
    /// # Supported algorithms
    /// - `ssh-rsa-cert-v01@openssh.com`
    /// - `ssh-dss-cert-v01@openssh.com`
    /// - `ecdsa-sha2-nistp256-cert-v01@openssh.com`
    /// - `ecdsa-sha2-nistp384-cert-v01@openssh.com`
    /// - `ecdsa-sha2-nistp521-cert-v01@openssh.com`
    /// - `ssh-ed25519-cert-v01@openssh.com`
    /// - `sk-ecdsa-sha2-nistp256-cert-v01@openssh.com` (FIDO/U2F key)
    /// - `sk-ecdsa-sha2-nistp384-cert-v01@openssh.com` (FIDO/U2F key)
    /// - `sk-ssh-ed25519-cert-v01@openssh.com` (FIDO/U2F key)
    /// - `ssh-mldsa-44-cert-v01@golang.org`
    /// - `ssh-mldsa-65-cert-v01@golang.org`
    /// - `ssh-mldsa-87-cert-v01@golang.org`
    /// - `ssh-mldsa44-ed25519-cert`
    /// - `ssh-mldsa87-p384-cert`
    ///
    /// With `alloc`, valid custom certificate names map to `Algorithm::Other`.
    ///
    /// [draft-ietf-sshm-cert]: https://www.ietf.org/archive/id/draft-ietf-sshm-cert-01.html
    ///
    /// # Errors
    /// Returns [`Error::AlgorithmUnknown`] for unknown names without `alloc`,
    /// or [`Error::Encoding`] for invalid custom names with `alloc`.
    pub fn new_certificate(id: &str) -> Result<Self> {
        match id {
            CERT_DSA => Ok(Algorithm::Dsa),
            CERT_ECDSA_SHA2_P256 => Ok(Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            }),
            CERT_ECDSA_SHA2_P384 => Ok(Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP384,
            }),
            CERT_ECDSA_SHA2_P521 => Ok(Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP521,
            }),
            CERT_ED25519 => Ok(Algorithm::Ed25519),
            CERT_RSA => Ok(Algorithm::Rsa { hash: None }),
            CERT_RSA_SHA2_256 => Ok(Algorithm::Rsa {
                hash: Some(HashAlg::Sha256),
            }),
            CERT_RSA_SHA2_512 => Ok(Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            }),
            CERT_SK_ECDSA_SHA2_P256 => Ok(Algorithm::SkEcdsaSha2NistP256),
            CERT_SK_ECDSA_SHA2_P384 => Ok(Algorithm::SkEcdsaSha2NistP384),
            CERT_SK_SSH_ED25519 => Ok(Algorithm::SkEd25519),
            #[cfg(feature = "mldsa-standalone")]
            CERT_MLDSA44 => Ok(Algorithm::MlDsa44),
            #[cfg(feature = "mldsa-standalone")]
            CERT_MLDSA65 => Ok(Algorithm::MlDsa65),
            #[cfg(feature = "mldsa-standalone")]
            CERT_MLDSA87 => Ok(Algorithm::MlDsa87),
            #[cfg(all(feature = "mldsa", feature = "ed25519"))]
            CERT_MLDSA44_ED25519 => Ok(Algorithm::MlDsa44Ed25519),
            #[cfg(all(feature = "mldsa", feature = "p384"))]
            CERT_MLDSA87_P384 => Ok(Algorithm::MlDsa87P384),
            #[cfg(feature = "alloc")]
            _ => Ok(Algorithm::Other(AlgorithmName::from_certificate_type(id)?)),
            #[cfg(not(feature = "alloc"))]
            _ => Err(Error::AlgorithmUnknown),
        }
    }

    /// Read the first field of a certificate before its signed bytes are available.
    /// A 64-byte custom algorithm name can grow by the length of `-cert-v01`.
    #[cfg(feature = "alloc")]
    pub(crate) fn decode_certificate(
        reader: &mut encoding::Decoder<impl encoding::Reader>,
    ) -> Result<Self> {
        let mut buf = [0; name::MAX_CERT_STR_LEN];
        Self::new_certificate(reader.read_string(&mut buf)?)
    }

    /// Recover the subject algorithm when a public key label names a certificate.
    /// Ordinary key labels already have their own variants. Only `Other` can
    /// contain a certificate label after decoding an `Algorithm`.
    #[cfg(feature = "alloc")]
    pub(crate) fn certificate_subject(&self) -> Option<Self> {
        match self {
            Self::Other(name) => Self::new_certificate(name.as_str()).ok(),
            _ => None,
        }
    }

    /// Get the string identifier which corresponds to this algorithm.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Algorithm::Dsa => SSH_DSA,
            Algorithm::Ecdsa { curve } => match curve {
                EcdsaCurve::NistP256 => ECDSA_SHA2_P256,
                EcdsaCurve::NistP384 => ECDSA_SHA2_P384,
                EcdsaCurve::NistP521 => ECDSA_SHA2_P521,
            },
            Algorithm::Ed25519 => SSH_ED25519,
            Algorithm::Rsa { hash } => match hash {
                None => SSH_RSA,
                Some(HashAlg::Sha256) => RSA_SHA2_256,
                Some(HashAlg::Sha512) => RSA_SHA2_512,
            },
            Algorithm::SkEcdsaSha2NistP256 => SK_ECDSA_SHA2_P256,
            Algorithm::SkEcdsaSha2NistP384 => SK_ECDSA_SHA2_P384,
            Algorithm::SkEd25519 => SK_SSH_ED25519,
            #[cfg(feature = "mldsa-standalone")]
            Algorithm::MlDsa44 => SSH_MLDSA44,
            #[cfg(feature = "mldsa-standalone")]
            Algorithm::MlDsa65 => SSH_MLDSA65,
            #[cfg(feature = "mldsa-standalone")]
            Algorithm::MlDsa87 => SSH_MLDSA87,
            #[cfg(all(feature = "mldsa", feature = "ed25519"))]
            Algorithm::MlDsa44Ed25519 => SSH_MLDSA44_ED25519,
            #[cfg(all(feature = "mldsa", feature = "p384"))]
            Algorithm::MlDsa87P384 => SSH_MLDSA87_P384,
            #[cfg(feature = "alloc")]
            Algorithm::Other(algorithm) => algorithm.as_str(),
        }
    }

    /// Get the string identifier which corresponds to the OpenSSH certificate
    /// format.
    ///
    /// Standalone ML-DSA uses the `-cert-v01@golang.org` suffix.
    /// See [draft-ietf-sshm-cert] for more information.
    ///
    /// [draft-ietf-sshm-cert]: https://www.ietf.org/archive/id/draft-ietf-sshm-cert-01.html
    #[cfg(feature = "alloc")]
    #[must_use]
    pub fn to_certificate_type(&self) -> String {
        match self {
            Algorithm::Dsa => CERT_DSA,
            Algorithm::Ecdsa { curve } => match curve {
                EcdsaCurve::NistP256 => CERT_ECDSA_SHA2_P256,
                EcdsaCurve::NistP384 => CERT_ECDSA_SHA2_P384,
                EcdsaCurve::NistP521 => CERT_ECDSA_SHA2_P521,
            },
            Algorithm::Ed25519 => CERT_ED25519,
            Algorithm::Rsa { hash: None } => CERT_RSA,
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha256),
            } => CERT_RSA_SHA2_256,
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            } => CERT_RSA_SHA2_512,
            Algorithm::SkEcdsaSha2NistP256 => CERT_SK_ECDSA_SHA2_P256,
            Algorithm::SkEcdsaSha2NistP384 => CERT_SK_ECDSA_SHA2_P384,
            Algorithm::SkEd25519 => CERT_SK_SSH_ED25519,
            #[cfg(feature = "mldsa-standalone")]
            Algorithm::MlDsa44 => CERT_MLDSA44,
            #[cfg(feature = "mldsa-standalone")]
            Algorithm::MlDsa65 => CERT_MLDSA65,
            #[cfg(feature = "mldsa-standalone")]
            Algorithm::MlDsa87 => CERT_MLDSA87,
            #[cfg(all(feature = "mldsa", feature = "ed25519"))]
            Algorithm::MlDsa44Ed25519 => CERT_MLDSA44_ED25519,
            #[cfg(all(feature = "mldsa", feature = "p384"))]
            Algorithm::MlDsa87P384 => CERT_MLDSA87_P384,
            Algorithm::Other(algorithm) => return algorithm.certificate_type(),
        }
        .to_owned()
    }

    /// Is the algorithm DSA?
    #[must_use]
    pub fn is_dsa(self) -> bool {
        self == Algorithm::Dsa
    }

    /// Is the algorithm ECDSA?
    #[must_use]
    pub fn is_ecdsa(self) -> bool {
        matches!(self, Algorithm::Ecdsa { .. })
    }

    /// Is the algorithm Ed25519?
    #[must_use]
    pub fn is_ed25519(self) -> bool {
        self == Algorithm::Ed25519
    }

    /// Is the algorithm RSA?
    #[must_use]
    pub fn is_rsa(self) -> bool {
        matches!(self, Algorithm::Rsa { .. })
    }

    /// Is the algorithm a standalone ML-DSA parameter set?
    #[cfg(feature = "mldsa-standalone")]
    #[must_use]
    pub fn is_mldsa(self) -> bool {
        matches!(self, Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87)
    }

    /// Is the algorithm the MLDSA44-Ed25519 composite scheme?
    #[cfg(all(feature = "mldsa", feature = "ed25519"))]
    #[must_use]
    pub fn is_mldsa44_ed25519(self) -> bool {
        matches!(self, Algorithm::MlDsa44Ed25519)
    }

    /// Is the algorithm the MLDSA87-P384 composite scheme?
    #[cfg(all(feature = "mldsa", feature = "p384"))]
    #[must_use]
    pub fn is_mldsa87_p384(self) -> bool {
        matches!(self, Algorithm::MlDsa87P384)
    }

    /// Return an error indicating this algorithm is unsupported.
    #[allow(dead_code)]
    pub(crate) fn unsupported_error(self) -> Error {
        Error::AlgorithmUnsupported { algorithm: self }
    }
}

impl AsRef<str> for Algorithm {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Label for Algorithm {}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl str::FromStr for Algorithm {
    type Err = LabelError;

    fn from_str(id: &str) -> core::result::Result<Self, LabelError> {
        match id {
            SSH_DSA => Ok(Algorithm::Dsa),
            ECDSA_SHA2_P256 => Ok(Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            }),
            ECDSA_SHA2_P384 => Ok(Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP384,
            }),
            ECDSA_SHA2_P521 => Ok(Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP521,
            }),
            RSA_SHA2_256 => Ok(Algorithm::Rsa {
                hash: Some(HashAlg::Sha256),
            }),
            RSA_SHA2_512 => Ok(Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            }),
            SSH_ED25519 => Ok(Algorithm::Ed25519),
            SSH_RSA => Ok(Algorithm::Rsa { hash: None }),
            SK_ECDSA_SHA2_P256 => Ok(Algorithm::SkEcdsaSha2NistP256),
            SK_ECDSA_SHA2_P384 => Ok(Algorithm::SkEcdsaSha2NistP384),
            SK_SSH_ED25519 => Ok(Algorithm::SkEd25519),
            #[cfg(feature = "mldsa-standalone")]
            SSH_MLDSA44 => Ok(Algorithm::MlDsa44),
            #[cfg(feature = "mldsa-standalone")]
            SSH_MLDSA65 => Ok(Algorithm::MlDsa65),
            #[cfg(feature = "mldsa-standalone")]
            SSH_MLDSA87 => Ok(Algorithm::MlDsa87),
            #[cfg(all(feature = "mldsa", feature = "ed25519"))]
            SSH_MLDSA44_ED25519 => Ok(Algorithm::MlDsa44Ed25519),
            #[cfg(all(feature = "mldsa", feature = "p384"))]
            SSH_MLDSA87_P384 => Ok(Algorithm::MlDsa87P384),
            #[cfg(feature = "alloc")]
            _ => Ok(Algorithm::Other(AlgorithmName::from_str(id)?)),
            #[cfg(not(feature = "alloc"))]
            _ => Err(LabelError::new(id)),
        }
    }
}

/// Elliptic curves supported for use with ECDSA.
#[derive(Copy, Clone, Debug, Eq, Hash, PartialEq, PartialOrd, Ord)]
pub enum EcdsaCurve {
    /// NIST P-256 (a.k.a. prime256v1, secp256r1)
    NistP256,

    /// NIST P-384 (a.k.a. secp384r1)
    NistP384,

    /// NIST P-521 (a.k.a. secp521r1)
    NistP521,
}

impl EcdsaCurve {
    /// Decode elliptic curve from the given string identifier.
    ///
    /// # Supported curves
    ///
    /// - `nistp256`
    /// - `nistp384`
    /// - `nistp521`
    ///
    /// # Errors
    /// Returns [`Error::Encoding`] in the event the algorithm name is not known.
    pub fn new(id: &str) -> Result<Self> {
        Ok(id.parse()?)
    }

    /// Get the string identifier which corresponds to this ECDSA elliptic curve.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            EcdsaCurve::NistP256 => "nistp256",
            EcdsaCurve::NistP384 => "nistp384",
            EcdsaCurve::NistP521 => "nistp521",
        }
    }

    /// Get the number of bytes needed to encode a field element for this curve.
    #[cfg(any(feature = "alloc", feature = "mldsa"))]
    pub(crate) const fn field_size(self) -> usize {
        match self {
            EcdsaCurve::NistP256 => 32,
            EcdsaCurve::NistP384 => 48,
            EcdsaCurve::NistP521 => 66,
        }
    }
}

impl AsRef<str> for EcdsaCurve {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl From<EcdsaCurve> for Algorithm {
    fn from(curve: EcdsaCurve) -> Algorithm {
        Algorithm::Ecdsa { curve }
    }
}

impl Label for EcdsaCurve {}

impl fmt::Display for EcdsaCurve {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl str::FromStr for EcdsaCurve {
    type Err = LabelError;

    fn from_str(id: &str) -> core::result::Result<Self, LabelError> {
        match id {
            "nistp256" => Ok(EcdsaCurve::NistP256),
            "nistp384" => Ok(EcdsaCurve::NistP384),
            "nistp521" => Ok(EcdsaCurve::NistP521),
            _ => Err(LabelError::new(id)),
        }
    }
}

/// Hashing algorithms a.k.a. digest functions.
#[derive(Copy, Clone, Debug, Default, Eq, Hash, PartialEq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum HashAlg {
    /// SHA-256
    #[default]
    Sha256,

    /// SHA-512
    Sha512,
}

impl HashAlg {
    /// Decode hash algorithm from the given string identifier.
    ///
    /// # Supported hash algorithms
    ///
    /// - `sha256`
    /// - `sha512`
    ///
    /// # Errors
    /// Returns [`Error::Encoding`] in the event the algorithm name is not known.
    pub fn new(id: &str) -> Result<Self> {
        Ok(id.parse()?)
    }

    /// Get the string identifier for this hash algorithm.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            HashAlg::Sha256 => SHA256,
            HashAlg::Sha512 => SHA512,
        }
    }

    /// Get the size of a digest produced by this hash function.
    #[must_use]
    pub const fn digest_size(self) -> usize {
        match self {
            HashAlg::Sha256 => 32,
            HashAlg::Sha512 => 64,
        }
    }

    /// Compute a digest of the given message using this hash function.
    #[cfg(all(feature = "alloc", feature = "sha2"))]
    #[must_use]
    pub fn digest(self, msg: &[u8]) -> Vec<u8> {
        match self {
            HashAlg::Sha256 => Sha256::digest(msg).to_vec(),
            HashAlg::Sha512 => Sha512::digest(msg).to_vec(),
        }
    }
}

impl Label for HashAlg {}

impl AsRef<str> for HashAlg {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for HashAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl str::FromStr for HashAlg {
    type Err = LabelError;

    fn from_str(id: &str) -> core::result::Result<Self, LabelError> {
        match id {
            SHA256 => Ok(HashAlg::Sha256),
            SHA512 => Ok(HashAlg::Sha512),
            _ => Err(LabelError::new(id)),
        }
    }
}

/// Associate an SSH [`HashAlg`] with the given type.
pub trait AssociatedHashAlg: Digest {
    /// Algorithm identifier for this hash.
    const HASH_ALG: HashAlg;
}

#[cfg(feature = "sha2")]
impl AssociatedHashAlg for Sha256 {
    const HASH_ALG: HashAlg = HashAlg::Sha256;
}

#[cfg(feature = "sha2")]
impl AssociatedHashAlg for Sha512 {
    const HASH_ALG: HashAlg = HashAlg::Sha512;
}

/// Key Derivation Function (KDF) algorithms.
#[derive(Copy, Clone, Debug, Default, Eq, Hash, PartialEq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum KdfAlg {
    /// None.
    None,

    /// bcrypt-pbkdf.
    #[default]
    Bcrypt,
}

impl KdfAlg {
    /// Decode KDF algorithm from the given `kdfname`.
    ///
    /// # Supported KDF names
    /// - `none`
    /// - `bcrypt`
    ///
    /// # Errors
    /// Returns [`Error::Encoding`] in the event the algorithm name is not known.
    pub fn new(kdfname: &str) -> Result<Self> {
        Ok(kdfname.parse()?)
    }

    /// Get the string identifier which corresponds to this algorithm.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => NONE,
            Self::Bcrypt => BCRYPT,
        }
    }

    /// Is the KDF algorithm "none"?
    #[must_use]
    pub fn is_none(self) -> bool {
        self == Self::None
    }
}

impl Label for KdfAlg {}

impl AsRef<str> for KdfAlg {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for KdfAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl str::FromStr for KdfAlg {
    type Err = LabelError;

    fn from_str(kdfname: &str) -> core::result::Result<Self, LabelError> {
        match kdfname {
            NONE => Ok(Self::None),
            BCRYPT => Ok(Self::Bcrypt),
            _ => Err(LabelError::new(kdfname)),
        }
    }
}
