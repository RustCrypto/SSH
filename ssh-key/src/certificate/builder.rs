//! OpenSSH certificate builder.

use super::{CertType, Certificate, Field, MAX_PRINCIPALS, TbsOffsets};
use crate::{Algorithm, Comment, Result, Signature, SigningKey, public};
use alloc::{
    collections::{BTreeMap, btree_map::Entry},
    string::String,
    vec::Vec,
};
use core::fmt::{self, Debug, Formatter};
use encoding::Encode;

#[cfg(feature = "rand_core")]
use rand_core::CryptoRng;
#[cfg(feature = "std")]
use {super::UnixTime, std::time::SystemTime};

#[cfg(doc)]
use crate::{Error, PrivateKey};

/// OpenSSH certificate builder.
///
/// This type provides the core functionality of an OpenSSH certificate
/// authority.
///
/// It can build and sign OpenSSH certificates.
///
/// ## Principals
///
/// Certificates are valid for a specific set of principal names:
///
/// - Usernames for [`CertType::User`].
/// - Hostnames for [`CertType::Host`].
///
/// When building a certificate, you will either need to specify principals
/// by calling [`Builder::valid_principal`] one or more times, or explicitly
/// marking a certificate as valid for all principals (i.e. "golden ticket")
/// using the [`Builder::all_principals_valid`] method.
///
/// ## Example
///
#[cfg_attr(all(feature = "ed25519", feature = "getrandom"), doc = " ```")]
#[cfg_attr(
    not(all(feature = "ed25519", feature = "getrandom")),
    doc = " ```ignore"
)]
/// # fn main() -> Result<(), ssh_key::Error> {
/// use ssh_key::{Algorithm, PrivateKey, certificate, getrandom::SysRng, rand_core::UnwrapErr};
/// use std::time::{SystemTime, UNIX_EPOCH};
///
/// // Generate the certificate authority's private key
/// let mut rng = UnwrapErr(SysRng);
/// let ca_key = PrivateKey::random(&mut rng, Algorithm::Ed25519)?;
///
/// // Generate a "subject" key to be signed by the certificate authority.
/// // Normally a user or host would do this locally and give the certificate
/// // authority the public key.
/// let subject_private_key = PrivateKey::random(&mut rng, Algorithm::Ed25519)?;
/// let subject_public_key = subject_private_key.public_key();
///
/// // Create certificate validity window
/// let valid_after = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
/// let valid_before = valid_after + (365 * 86400); // e.g. 1 year
///
/// // Initialize certificate builder
/// let mut cert_builder = certificate::Builder::new_with_random_nonce(
///     &mut rng,
///     subject_public_key,
///     valid_after,
///     valid_before,
/// )?;
/// cert_builder.serial(42)?; // Optional: serial number chosen by the CA
/// cert_builder.key_id("nobody-cert-02")?; // Optional: CA-specific key identifier
/// cert_builder.cert_type(certificate::CertType::User)?; // User or host certificate
/// cert_builder.valid_principal("nobody")?; // Unix username or hostname
/// cert_builder.comment("nobody@example.com")?; // Comment (typically an email address)
///
/// // Sign and return the `Certificate` for `subject_public_key`
/// let cert = cert_builder.sign(&ca_key)?;
/// # Ok(())
/// # }
/// ```
pub struct Builder {
    public_key: public::KeyData,
    nonce: Vec<u8>,
    serial: Option<u64>,
    cert_type: Option<CertType>,
    key_id: Option<String>,
    valid_principals: Option<Vec<String>>,
    valid_after: u64,
    valid_before: u64,
    critical_options: Entries,
    extensions: Entries,
    comment: Option<Comment>,
}

impl Builder {
    /// Recommended size for a nonce.
    pub const RECOMMENDED_NONCE_SIZE: usize = 16;

    /// Create a new certificate builder for the given subject's public key.
    ///
    /// Also requires a nonce (random value typically 16 or 32 bytes long) and the validity window
    /// of the certificate as Unix seconds.
    ///
    /// # Errors
    /// Returns [`Error::CertificateFieldInvalid`] if `valid_before < valid_after`.
    pub fn new(
        nonce: impl Into<Vec<u8>>,
        public_key: impl Into<public::KeyData>,
        valid_after: u64,
        valid_before: u64,
    ) -> Result<Self> {
        if valid_before < valid_after {
            return Err(Field::ValidBefore.invalid_error());
        }

        Ok(Self {
            nonce: nonce.into(),
            public_key: public_key.into(),
            serial: None,
            cert_type: None,
            key_id: None,
            valid_principals: None,
            valid_after,
            valid_before,
            critical_options: Entries::default(),
            extensions: Entries::default(),
            comment: None,
        })
    }

    /// Create a new certificate builder with the validity window specified using [`SystemTime`]s.
    ///
    /// # Errors
    /// Returns [`Error::CertificateFieldInvalid`] if `valid_before < valid_after`.
    #[cfg(feature = "std")]
    pub fn new_with_validity_times(
        nonce: impl Into<Vec<u8>>,
        public_key: impl Into<public::KeyData>,
        valid_after: SystemTime,
        valid_before: SystemTime,
    ) -> Result<Self> {
        let valid_after =
            UnixTime::try_from(valid_after).map_err(|_| Field::ValidAfter.invalid_error())?;

        let valid_before =
            UnixTime::try_from(valid_before).map_err(|_| Field::ValidBefore.invalid_error())?;

        Self::new(nonce, public_key, valid_after.into(), valid_before.into())
    }

    /// Create a new certificate builder, generating a random nonce using the provided random number
    /// generator.
    ///
    /// # Errors
    /// Returns [`Error::CertificateFieldInvalid`] if `valid_before < valid_after`.
    #[cfg(feature = "rand_core")]
    pub fn new_with_random_nonce(
        rng: &mut impl CryptoRng,
        public_key: impl Into<public::KeyData>,
        valid_after: u64,
        valid_before: u64,
    ) -> Result<Self> {
        let mut nonce = vec![0u8; Self::RECOMMENDED_NONCE_SIZE];
        rng.fill_bytes(&mut nonce);
        Self::new(nonce, public_key, valid_after, valid_before)
    }

    /// Set certificate serial number.
    ///
    /// Default: `0`.
    ///
    /// # Errors
    /// Returns [`Error::CertificateFieldInvalid`] if called multiple times.
    pub fn serial(&mut self, serial: u64) -> Result<&mut Self> {
        if self.serial.is_some() {
            return Err(Field::Serial.invalid_error());
        }

        self.serial = Some(serial);
        Ok(self)
    }

    /// Set certificate type: user or host.
    ///
    /// Default: [`CertType::User`].
    ///
    /// # Errors
    /// Returns [`Error::CertificateFieldInvalid`] if called multiple times.
    pub fn cert_type(&mut self, cert_type: CertType) -> Result<&mut Self> {
        if self.cert_type.is_some() {
            return Err(Field::Type.invalid_error());
        }

        self.cert_type = Some(cert_type);
        Ok(self)
    }

    /// Set key ID: label to identify this particular certificate.
    ///
    /// Default `""`
    ///
    /// # Errors
    /// Returns [`Error::CertificateFieldInvalid`] if called multiple times.
    pub fn key_id(&mut self, key_id: impl Into<String>) -> Result<&mut Self> {
        if self.key_id.is_some() {
            return Err(Field::KeyId.invalid_error());
        }

        self.key_id = Some(key_id.into());
        Ok(self)
    }

    /// Add a principal (i.e. username or hostname) to `valid_principals`.
    ///
    /// # Errors
    /// Returns [`Error::CertificateFieldInvalid`] if 256 principals have already been added.
    pub fn valid_principal(&mut self, principal: impl Into<String>) -> Result<&mut Self> {
        match &mut self.valid_principals {
            Some(principals) => {
                if principals.len() >= MAX_PRINCIPALS {
                    return Err(Field::ValidPrincipals.invalid_error());
                }

                principals.push(principal.into());
            }
            None => self.valid_principals = Some(vec![principal.into()]),
        }

        Ok(self)
    }

    /// Mark this certificate as being valid for all principals.
    ///
    /// <div class="warning">
    /// <b>Security Warning</b>
    ///
    /// Use this method with care! It generates "golden ticket" certificates which can e.g.
    /// authenticate as any user on a system, or impersonate any host.
    /// </div>
    ///
    /// # Errors
    /// Currently does not return errors.
    pub fn all_principals_valid(&mut self) -> Result<&mut Self> {
        self.valid_principals = Some(Vec::new());
        Ok(self)
    }

    /// Add a critical option with its exact payload, excluding the outer length.
    /// Use an empty slice for a flag or [`Encode::encode_vec`] for a structured value.
    ///
    /// The option name determines the payload format. The builder accepts
    /// arbitrary bytes. Relying parties must understand and enforce every
    /// critical option before accepting the certificate.
    ///
    /// # Errors
    /// Returns [`Error::CertificateFieldInvalid`] for duplicate names in this section.
    pub fn critical_option_data(
        &mut self,
        name: impl Into<String>,
        data: impl Into<Vec<u8>>,
    ) -> Result<&mut Self> {
        self.critical_options
            .insert(name.into(), data.into(), Field::CriticalOptions)?;
        Ok(self)
    }

    /// Add an extension with its exact payload, excluding the outer length.
    /// Use an empty slice for a flag or [`Encode::encode_vec`] for a structured value.
    ///
    /// ```
    /// # fn add_extensions(builder: &mut ssh_key::certificate::Builder) -> ssh_key::Result<()> {
    /// use ssh_key::encoding::Encode;
    ///
    /// builder.extension_data("permit-pty", [])?;
    /// builder.extension_data("empty@example.com", "".encode_vec()?)?;
    /// builder.extension_data("opaque@example.com", [0xff, 0, 7])?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    /// Returns [`Error::CertificateFieldInvalid`] for duplicate names in this section.
    pub fn extension_data(
        &mut self,
        name: impl Into<String>,
        data: impl Into<Vec<u8>>,
    ) -> Result<&mut Self> {
        self.extensions
            .insert(name.into(), data.into(), Field::Extensions)?;
        Ok(self)
    }

    /// Add a comment to this certificate.
    ///
    /// Default `""`
    ///
    /// # Errors
    /// Returns [`Error::CertificateFieldInvalid`] if called multiple times.
    pub fn comment(&mut self, comment: impl Into<Comment>) -> Result<&mut Self> {
        if self.comment.is_some() {
            return Err(Field::Comment.invalid_error());
        }

        self.comment = Some(comment.into());
        Ok(self)
    }

    /// Sign the certificate using the provided signer type.
    ///
    /// The [`PrivateKey`] type can be used as a signer.
    ///
    /// # Errors
    /// - Returns [`Error::CertificateFieldInvalid`] if any fields are invalid.
    /// - Returns [`Error::Signature`] if signature generation failed.
    pub fn sign<S: SigningKey>(self, signing_key: &S) -> Result<Certificate> {
        // Empty valid principals result in a "golden ticket", so this check
        // ensures that was explicitly configured via `all_principals_valid`.
        let valid_principals = match self.valid_principals {
            Some(principals) => principals,
            None => return Err(Field::ValidPrincipals.invalid_error()),
        };

        let signature_key = signing_key.public_key();

        if signature_key.is_certificate()
            || Algorithm::new_certificate(signature_key.algorithm().as_str()).is_ok()
        {
            return Err(Field::SignatureKey.invalid_error());
        }

        let mut cert = Certificate {
            algorithm: self.public_key.algorithm(),
            tbs_certificate: Vec::new(),
            offsets: TbsOffsets::default(),
            public_key: self.public_key,
            serial: self.serial.unwrap_or_default(),
            cert_type: self.cert_type.unwrap_or_default(),
            principal_count: valid_principals.len(),
            valid_after: self.valid_after,
            valid_before: self.valid_before,
            comment: self.comment.unwrap_or_default(),
            signature_key,
            signature: Signature::placeholder(),
        };

        cert.encode_tbs(
            &self.nonce,
            self.key_id.as_deref().unwrap_or_default(),
            &valid_principals,
            &self.critical_options,
            &self.extensions,
        )?;
        // Entries already guarantees UTF-8 names, strict ordering, and unique
        // keys. Apply the same size bound as the slice decoder before signing.
        encoding::Decoder::from_bytes(&cert.tbs_certificate)?;
        cert.signature = signing_key.try_sign(&cert.tbs_certificate)?;

        #[cfg(all(debug_assertions, feature = "sha2"))]
        cert.validate_at(
            cert.valid_after,
            &[cert.signature_key.fingerprint(Default::default())],
        )?;

        #[cfg(all(debug_assertions, not(feature = "sha2")))]
        cert.verify_signature()?;

        Ok(cert)
    }
}

/// Only the builder owns option payloads. The finished certificate borrows
/// them from its signed bytes. Sorted iteration enforces the wire order.
#[derive(Default)]
pub(super) struct Entries(BTreeMap<String, Vec<u8>>);

impl Entries {
    fn insert(&mut self, name: String, data: Vec<u8>, field: Field) -> Result<()> {
        match self.0.entry(name) {
            Entry::Vacant(slot) => {
                slot.insert(data);
                Ok(())
            }
            Entry::Occupied(_) => Err(field.invalid_error()),
        }
    }

    pub(super) fn encode(&self, writer: &mut Vec<u8>) -> encoding::Result<()> {
        // Reserve the enclosing SSH length and fill it after writing the
        // entries. Each name and each value supplies its own length prefix.
        let start = writer.len();
        0u32.encode(writer)?;
        let body = writer.len();
        for (name, data) in &self.0 {
            name.encode(writer)?;
            data.encode(writer)?;
        }
        let len = u32::try_from(writer.len() - body).map_err(|_| encoding::Error::Length)?;
        writer[start..body].copy_from_slice(&len.to_be_bytes());
        Ok(())
    }
}

impl Debug for Builder {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("Builder").finish_non_exhaustive()
    }
}
