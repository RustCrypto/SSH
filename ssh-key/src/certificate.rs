//! OpenSSH certificate support.

mod builder;
mod cert_type;
mod field;
pub mod options;
pub mod principals;
mod unix_time;

pub use self::{
    builder::Builder,
    cert_type::CertType,
    field::Field,
    options::{OptionData, Options},
    principals::Principals,
};

use crate::{
    Algorithm, Comment, Error, Result, Signature,
    public::{KeyData, SshFormat},
};
use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use core::{
    cmp::Ordering,
    hash::{Hash, Hasher},
    ops::Range,
    str::{self, FromStr},
};
use encoding::{CheckedSum, Decode, Decoder, Encode, Reader, Writer};
use signature::Verifier;

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize, de, ser};

#[cfg(feature = "sha2")]
use crate::{Fingerprint, HashAlg};

#[cfg(feature = "std")]
use {
    self::unix_time::UnixTime,
    std::{fs, path::Path, time::SystemTime},
};

/// Maximum number of certificate principals. Matches OpenSSH's `SSHKEY_CERT_MAX_PRINCIPALS`.
/// <https://github.com/openssh/openssh-portable/blob/65666f4/sshkey.h#L96>
const MAX_PRINCIPALS: usize = 256;

/// OpenSSH certificate as specified in [draft-ietf-sshm-cert].
///
/// OpenSSH supports X.509-like certificate authorities, but using a custom encoding format.
///
/// The signed portion is retained verbatim when decoding and reused for signature verification
/// and encoding. Certificates created with [`Builder`] retain the exact bytes passed to the signer.
/// The nonce, key ID, and principal names borrow that same buffer.
///
/// [`Self::critical_options`] and [`Self::extensions`] borrow all
/// signed names and payloads. Parsing checks framing and strictly increasing
/// names. Each option defines its own payload format.
///
/// <div class="warning">
///
/// **A valid signature alone does not authorize a certificate.** An application
/// must reject any critical option it cannot recognize, decode, and enforce.
/// Even an unknown binary option can express a mandatory restriction.
/// See [Certificate Validation](#certificate-validation) below.
///
/// </div>
///
/// # Certificate Validation
///
/// For a certificate to be trusted, the following properties MUST be validated:
///
/// - Certificate is signed by a trusted certificate authority (CA)
/// - Signature over the certificate verifies successfully
/// - Current time is within the certificate's validity window
/// - Certificate authorizes the expected principal
/// - Certificate type matches the intended role (user or host)
/// - All critical options are recognized, valid, and enforced.
///
/// With `sha2`, `validate_at` checks the issuer, signature, and validity window.
/// With `sha2` and `std`, `validate` performs the same checks using the system clock.
/// The application must check the principal, role, and critical options.
///
/// ## Example
///
/// The following example walks through how to implement the steps outlined above for validating a
/// certificate:
///
#[cfg_attr(all(feature = "p256", feature = "std"), doc = " ```")]
#[cfg_attr(not(all(feature = "p256", feature = "std")), doc = " ```ignore")]
/// # fn main() -> Result<(), ssh_key::Error> {
/// use ssh_key::{Certificate, Fingerprint};
/// use std::str::FromStr;
///
/// // List of trusted certificate authority (CA) fingerprints
/// let ca_fingerprints = [
///     Fingerprint::from_str("SHA256:JQ6FV0rf7qqJHZqIj4zNH8eV0oB8KLKh9Pph3FTD98g")?
/// ];
///
/// // Certificate to be validated
/// let certificate = Certificate::from_str(
///     "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIE7x9ln6uZLLkfXM8iatrnAAuytVHeCznU8VlEgx7TvLAAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqtiAAAAAAAAAAAAAAABAAAAFGVkMjU1MTktd2l0aC1wMjU2LWNhAAAAAAAAAABiUZm7AAAAAPTaMrsAAAAAAAAAggAAABVwZXJtaXQtWDExLWZvcndhcmRpbmcAAAAAAAAAF3Blcm1pdC1hZ2VudC1mb3J3YXJkaW5nAAAAAAAAABZwZXJtaXQtcG9ydC1mb3J3YXJkaW5nAAAAAAAAAApwZXJtaXQtcHR5AAAAAAAAAA5wZXJtaXQtdXNlci1yYwAAAAAAAAAAAAAAaAAAABNlY2RzYS1zaGEyLW5pc3RwMjU2AAAACG5pc3RwMjU2AAAAQQR8H9hzDOU0V76NkkCY7DZIgw+SqoojY6xlb91FIfpjE+UR8YkbTp5ar44ULQatFaZqQlfz8FHYTooOL5G6gHBHAAAAZAAAABNlY2RzYS1zaGEyLW5pc3RwMjU2AAAASQAAACEA/0Cwxhkac5AeNYE958j8GgvmkIESDH1TE7QYIqxsFsIAAAAgTEw8WVjlz8AnvyaKGOUELMpyFFJagtD2JFAIAJvilrc= user@example.com"
/// )?;
///
/// // Perform basic certificate validation, ensuring that the certificate is
/// // signed by a trusted certificate authority (CA) and checking that the
/// // current system clock time is within the certificate's validity window
/// certificate.validate(&ca_fingerprints)?;
///
/// // This example expects a user certificate and supports no critical options.
/// // An empty principal list permits any principal of this role.
/// let principals = certificate.valid_principals();
/// if !certificate.cert_type().is_user()
///     || (!principals.is_empty() && !principals.contains("alice"))
///     || !certificate.critical_options().is_empty()
/// {
///     return Err(ssh_key::Error::CertificateValidation);
/// }
///
/// // If we've made it this far, the certificate can be trusted
/// Ok(())
/// # }
/// ```
///
/// # Certificate Builder (SSH CA support)
///
/// This crate implements all of the functionality needed for a pure Rust SSH certificate authority
/// which can build and sign OpenSSH certificates.
///
/// See the [`Builder`] type's documentation for more information.
///
/// # `serde` support
///
/// Enable `serde` to serialize and deserialize certificates.
///
/// The serialization uses a binary encoding with binary formats like bincode and CBOR, and the
/// OpenSSH string serialization when used with human-readable formats like JSON and TOML.
///
/// [draft-ietf-sshm-cert]: https://www.ietf.org/archive/id/draft-ietf-sshm-cert-01.html
#[derive(Clone, Debug)]
pub struct Certificate {
    /// Public key data.
    public_key: KeyData,

    /// Serial number.
    serial: u64,

    /// Certificate type.
    cert_type: CertType,

    /// Number of strings in the signed principals field, including empty names.
    principal_count: usize,

    /// Valid after.
    valid_after: u64,

    /// Valid before.
    valid_before: u64,

    /// Signature key of signing CA.
    signature_key: KeyData,

    /// Signature over the certificate.
    signature: Signature,

    /// Comment on the certificate.
    comment: Comment,

    /// Certificate algorithm, including any RSA hash selection in the wire identifier.
    algorithm: Algorithm,

    /// Exact signed bytes, from the initial algorithm string through the signature key.
    tbs_certificate: Vec<u8>,

    /// Boundaries of SSH strings in `tbs_certificate`.
    offsets: TbsOffsets,
}

/// Positions include each string's four-byte length prefix. Adjacent strings share
/// a boundary, e.g. the end of the key ID is the start of the principals field.
/// Relative offsets remain valid when the signed bytes are moved or cloned.
#[derive(Clone, Debug, Default)]
struct TbsOffsets {
    nonce: u32,
    nonce_end: u32,
    key_id: u32,
    principals: u32,
    principals_end: u32,
    critical_options: u32,
    extensions: u32,
    reserved: u32,
    reserved_end: u32,
}

fn offset(value: usize) -> encoding::Result<u32> {
    u32::try_from(value).map_err(|_| encoding::Error::Length)
}

impl Certificate {
    /// Parse an OpenSSH-formatted certificate.
    ///
    /// OpenSSH-formatted certificates look like the following
    /// (i.e. similar to OpenSSH public keys with `-cert-v01@openssh.com`):
    ///
    /// ```text
    /// ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlc...8REbCaAw== user@example.com
    /// ```
    ///
    /// # Errors
    /// - Returns [`Error::AlgorithmUnknown`] in the event of an algorithm mismatch.
    /// - Returns [`Error::Encoding`] in the event of an encoding error.
    /// - Returns [`Error::CertificateFieldInvalid`] if a certificate field is invalid.
    pub fn from_openssh(certificate_str: &str) -> Result<Self> {
        let encapsulation = SshFormat::decode(certificate_str.trim_end().as_bytes())?;
        let mut reader = Decoder::from_base64(encapsulation.base64_data)?;
        let mut cert = Certificate::decode(&mut reader)?;

        // Verify that the algorithm in the Base64-encoded data matches the text
        if encapsulation.algorithm_id != cert.algorithm_id()? {
            return Err(Error::AlgorithmUnknown);
        }

        cert.comment = Comment::from(encapsulation.comment);
        Ok(reader.finish(cert)?)
    }

    /// Parse a raw binary OpenSSH certificate.
    ///
    /// # Errors
    /// - Returns [`Error::Encoding`] in the event of an encoding error.
    /// - Returns [`Error::CertificateFieldInvalid`] if a certificate field is invalid.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut reader = Decoder::from_bytes(bytes)?;
        let cert = Certificate::decode(&mut reader)?;
        Ok(reader.finish(cert)?)
    }

    /// Encode OpenSSH certificate to a [`String`].
    ///
    /// Only the valid UTF-8 prefix of the comment is included.
    ///
    /// # Errors
    /// Returns [`Error::Encoding`] in the event of an encoding error.
    pub fn to_openssh(&self) -> Result<String> {
        SshFormat::encode_string(self.algorithm_id()?, self, self.comment.as_str_lossy())
    }

    /// Serialize OpenSSH certificate as raw bytes.
    ///
    /// # Errors
    /// Returns [`Error::Encoding`] in the event of an encoding error.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        Ok(self.encode_vec()?)
    }

    /// Read OpenSSH certificate from a file.
    ///
    /// # Errors
    /// - Returns [`Error::Io`] in the event of an I/O error.
    /// - Returns [`Error::Encoding`] in the event of an encoding error.
    #[cfg(feature = "std")]
    pub fn read_file(path: &Path) -> Result<Self> {
        let input = fs::read_to_string(path)?;
        Self::from_openssh(&input)
    }

    /// Write OpenSSH certificate to a file.
    ///
    /// # Errors
    /// - Returns [`Error::Io`] in the event of an I/O error.
    /// - Returns [`Error::Encoding`] in the event of an encoding error.
    #[cfg(feature = "std")]
    pub fn write_file(&self, path: &Path) -> Result<()> {
        let encoded = self.to_openssh()?;
        fs::write(path, encoded.as_bytes())?;
        Ok(())
    }

    /// Get the algorithm identified by this certificate.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm.clone()
    }

    /// Borrow the full comment, including any non-UTF-8 bytes.
    ///
    /// The comment is outside the signed certificate and is omitted by [`Self::to_bytes`].
    #[must_use]
    pub fn comment(&self) -> &Comment {
        &self.comment
    }

    /// Set the comment on this certificate.
    pub fn set_comment(&mut self, comment: impl Into<Comment>) {
        self.comment = comment.into();
    }

    /// Nonces are a CA-provided random bitstring of arbitrary length
    /// (but typically 16 or 32 bytes).
    ///
    /// It's included to make attacks that depend on inducing collisions in the
    /// signature hash infeasible.
    #[must_use]
    pub fn nonce(&self) -> &[u8] {
        self.section(self.offsets.nonce..self.offsets.nonce_end)
    }

    /// Get this certificate's public key data.
    #[must_use]
    pub fn public_key(&self) -> &KeyData {
        &self.public_key
    }

    /// Optional certificate serial number set by the CA to provide an
    /// abbreviated way to refer to certificates from that CA.
    ///
    /// If a CA does not wish to number its certificates, it must set this
    /// field to zero.
    #[must_use]
    pub fn serial(&self) -> u64 {
        self.serial
    }

    /// Specifies whether this certificate is for identification of a user or
    /// a host.
    #[must_use]
    pub fn cert_type(&self) -> CertType {
        self.cert_type
    }

    /// Key IDs are a free-form text field that is filled in by the CA at the
    /// time of signing.
    ///
    /// The intention is that the contents of this field are used to identify
    /// the identity principal in log messages.
    ///
    /// Borrows the signed bytes and checks UTF-8 on each call.
    #[must_use]
    #[allow(
        clippy::missing_panics_doc,
        reason = "the decoder checks UTF-8 and the builder accepts only strings"
    )]
    pub fn key_id(&self) -> &str {
        str::from_utf8(self.section(self.offsets.key_id..self.offsets.principals))
            .expect("validated certificate key ID")
    }

    /// List of 0 to 256 principals for which this certificate is valid.
    ///
    /// Principals are hostnames for host certificates and usernames for user
    /// certificates.
    ///
    /// As a special case, a zero-length "valid principals" field means the
    /// certificate is valid for any principal of the specified type.
    /// [`Principals::contains`] only checks explicitly listed names.
    #[must_use]
    pub fn valid_principals(&self) -> Principals<'_> {
        Principals::validated(
            self.section(self.offsets.principals..self.offsets.principals_end),
            self.principal_count,
        )
    }

    /// Valid after (Unix time), i.e. certificate issuance time.
    #[must_use]
    pub fn valid_after(&self) -> u64 {
        self.valid_after
    }

    /// Valid before (Unix time), i.e. certificate expiration time.
    #[must_use]
    pub fn valid_before(&self) -> u64 {
        self.valid_before
    }

    /// Valid after (system time), i.e. certificate issuance time.
    ///
    /// # Returns
    /// - `Some` if the `u64` value is a valid `SystemTime`
    /// - `None` if it is not (i.e. overflows `i64`)
    #[cfg(feature = "std")]
    pub fn valid_after_time(&self) -> Option<SystemTime> {
        UnixTime::try_from(self.valid_after).ok().map(Into::into)
    }

    /// Valid before (system time), i.e. certificate expiration time.
    ///
    /// # Returns
    /// - `Some` if the `u64` value is a valid `SystemTime`
    /// - `None` if it is not (i.e. overflows `i64`, effectively never-expiring)
    #[cfg(feature = "std")]
    pub fn valid_before_time(&self) -> Option<SystemTime> {
        UnixTime::try_from(self.valid_before).ok().map(Into::into)
    }

    /// Borrow every signed critical option, including unknown names and binary payloads.
    ///
    /// <div class="warning">
    ///
    /// **Check the entire section.** If the application supports no critical
    /// options, require `cert.critical_options().is_empty()`. Otherwise,
    /// iterate through every entry and reject unsupported names, malformed
    /// payloads, and restrictions the application cannot enforce. Checking
    /// for a few known names with [`Options::get`] can miss other restrictions.
    ///
    /// </div>
    ///
    /// See [section 2.4 of the certificate specification](https://www.ietf.org/archive/id/draft-ietf-sshm-cert-01.html#section-2.4).
    #[must_use]
    pub fn critical_options(&self) -> Options<'_> {
        Options::validated(self.section(self.offsets.critical_options..self.offsets.extensions))
    }

    /// Borrow every signed extension, including opaque payloads. Use this view
    /// for presence checks and to distinguish flags from encoded empty strings.
    #[must_use]
    pub fn extensions(&self) -> Options<'_> {
        Options::validated(self.section(self.offsets.extensions..self.offsets.reserved))
    }

    /// Signature key of signing CA.
    #[must_use]
    pub fn signature_key(&self) -> &KeyData {
        &self.signature_key
    }

    /// Signature computed over all preceding fields from the initial string up
    /// to, and including the signature key.
    #[must_use]
    pub fn signature(&self) -> &Signature {
        &self.signature
    }

    /// Perform certificate validation using the system clock to check that
    /// the current time is within the certificate's validity window.
    ///
    /// <div class="warning">
    /// <b>Security Warning: Some Assembly Required</b>
    ///
    /// See [`Certificate::validate_at`] documentation for important notes on how to properly
    /// validate certificates!
    /// </div>
    ///
    /// # Errors
    /// Returns [`Error::CertificateValidation`] if the certificate failed to validate
    #[cfg(all(feature = "sha2", feature = "std"))]
    pub fn validate<'a, I>(&self, ca_fingerprints: I) -> Result<()>
    where
        I: IntoIterator<Item = &'a Fingerprint>,
    {
        self.validate_at(UnixTime::now()?.into(), ca_fingerprints)
    }

    /// Perform certificate validation.
    ///
    /// Checks for the following:
    ///
    /// - Specified Unix timestamp is within the certificate's valid range
    /// - Certificate's signature validates against the public key included in the certificate
    /// - Fingerprint of the public key included in the certificate matches one of the trusted
    ///   certificate authority (CA) fingerprints provided in the `ca_fingerprints` parameter.
    ///
    /// NOTE: only SHA-256 fingerprints are supported at this time.
    ///
    /// <div class="warning">
    /// <b>Security Warning: Some Assembly Required</b>
    ///
    /// This method does not interpret any critical options. A certificate
    /// containing an unknown binary restriction can pass these checks.
    ///
    /// If this method succeeds, the following properties still need to be checked to ensure the
    /// certificate is valid:
    ///
    /// - [`Self::cert_type`] matches the intended role (user or host).
    /// - [`Self::valid_principals`] is empty or contains the expected principal.
    /// - Every entry in [`Self::critical_options`] is recognized, valid, and enforced.
    /// </div>
    ///
    /// # Errors
    /// Returns [`Error::CertificateValidation`] if the certificate failed to validate
    #[cfg(feature = "sha2")]
    pub fn validate_at<'a, I>(&self, unix_timestamp: u64, ca_fingerprints: I) -> Result<()>
    where
        I: IntoIterator<Item = &'a Fingerprint>,
    {
        self.verify_signature()?;

        // TODO(tarcieri): support non SHA-256 public key fingerprints?
        let cert_fingerprint = self.signature_key.fingerprint(HashAlg::Sha256);

        if !ca_fingerprints.into_iter().any(|f| f == &cert_fingerprint) {
            return Err(Error::CertificateValidation);
        }

        // From draft-ietf-sshm-cert:
        //
        //  "valid after" and "valid before" specify a validity period for the
        //  certificate. Each represents a time in seconds since 1970-01-01
        //  A certificate is considered valid if:
        //
        //     valid after <= current time < valid before
        if self.valid_after <= unix_timestamp && unix_timestamp < self.valid_before {
            Ok(())
        } else {
            Err(Error::CertificateValidation)
        }
    }

    /// Verify the signature on the certificate against the public key in the
    /// certificate.
    ///
    /// <div class="warning">
    /// <b>Security Warning: DON'T USE THIS!</b>
    ///
    /// This function alone does not provide any security guarantees whatsoever.
    ///
    /// It verifies the signature in the certificate matches the CA public key in the certificate,
    /// but does not ensure the CA is trusted.
    ///
    /// It is public only for testing purposes, and deliberately hidden from the documentation for
    /// that reason.
    /// </div>
    #[doc(hidden)]
    pub fn verify_signature(&self) -> Result<()> {
        self.signature_key
            .verify(&self.tbs_certificate, &self.signature)
            .map_err(|_| Error::CertificateValidation)
    }

    /// The first SSH string ends at the nonce. Use the exact signed identifier,
    /// including any RSA hash selection, for the OpenSSH text representation.
    fn algorithm_id(&self) -> Result<&str> {
        Ok(str::from_utf8(self.section(0..self.offsets.nonce))?)
    }

    /// Borrow a string body using the positions recorded while encoding or decoding it.
    fn section(&self, range: Range<u32>) -> &[u8] {
        // Both positions originated as usize offsets in this immutable buffer.
        // The enclosing SSH string always includes a complete length prefix.
        let [start, end] = [range.start, range.end]
            .map(|pos| usize::try_from(pos).expect("TBS position fits usize"));
        &self.tbs_certificate[start + 4..end]
    }

    /// Compare and hash option sections by their exact wire bytes. In particular,
    /// a flag and a nested empty string remain distinct.
    fn comparison_key(&self) -> impl Ord + Hash + '_ {
        (
            (
                self.nonce(),
                &self.public_key,
                self.serial,
                &self.cert_type,
                self.key_id(),
                self.valid_principals(),
                self.valid_after,
                self.valid_before,
            ),
            (
                self.critical_options().as_bytes(),
                self.extensions().as_bytes(),
                self.section(self.offsets.reserved..self.offsets.reserved_end),
                &self.signature_key,
                &self.signature,
                &self.comment,
                &self.algorithm,
                &self.tbs_certificate,
            ),
        )
    }

    /// Encode the fields of a newly built certificate before signing it.
    fn encode_tbs(
        &mut self,
        nonce: &[u8],
        key_id: &str,
        principals: &[String],
        critical: &builder::Entries,
        extensions: &builder::Entries,
    ) -> encoding::Result<()> {
        let writer = &mut self.tbs_certificate;
        self.algorithm.to_certificate_type().encode(writer)?;
        self.offsets.nonce = offset(writer.len())?;
        nonce.encode(writer)?;
        self.offsets.nonce_end = offset(writer.len())?;
        self.public_key.encode_key_data(writer)?;
        self.serial.encode(writer)?;
        self.cert_type.encode(writer)?;
        self.offsets.key_id = offset(writer.len())?;
        key_id.encode(writer)?;
        self.offsets.principals = offset(writer.len())?;
        principals.encode(writer)?;
        self.offsets.principals_end = offset(writer.len())?;
        self.valid_after.encode(writer)?;
        self.valid_before.encode(writer)?;
        self.offsets.critical_options = offset(writer.len())?;
        critical.encode(writer)?;
        self.offsets.extensions = offset(writer.len())?;
        extensions.encode(writer)?;
        self.offsets.reserved = offset(writer.len())?;
        0u32.encode(writer)?; // empty reserved string
        self.offsets.reserved_end = offset(writer.len())?;
        self.signature_key.encode_prefixed(writer)
    }

    /// Decode [`Certificate`] for the specified algorithm.
    ///
    /// The initial algorithm string has already been consumed. Its encoding is supplied by
    /// `algorithm.to_certificate_type()`; the remaining signed bytes are retained verbatim.
    ///
    /// # Errors
    /// - Returns [`Error::Encoding`] in the event of an encoding error.
    /// - Returns [`Error::CertificateFieldInvalid`] if a certificate field is invalid.
    pub fn decode_as(algorithm: Algorithm, reader: &mut Decoder<impl Reader>) -> Result<Self> {
        Self::decode_inner(Some(algorithm), reader)
    }

    fn decode_inner(
        algorithm: Option<Algorithm>,
        reader: &mut Decoder<impl Reader>,
    ) -> Result<Self> {
        let mut source = reader.clone();
        let mut tbs = Vec::new();
        let algorithm = match algorithm {
            Some(algorithm) => {
                // The caller already consumed the algorithm string.
                algorithm.to_certificate_type().encode(&mut tbs)?;
                algorithm
            }
            None => Algorithm::decode_certificate(reader)?,
        };

        // Measure the bytes consumed rather than re-encoding fields. A decoded
        // key can have a shorter canonical encoding. With decode_as, the
        // algorithm is already in tbs and precedes the start of source.
        let prefix = tbs.len();
        let position = |r: &Decoder<_>| {
            offset([prefix, source.remaining_len() - r.remaining_len()].checked_sum()?)
        };

        let nonce = position(reader)?;
        reader.drain_prefixed()?;
        let nonce_end = position(reader)?;
        let public_key = KeyData::decode_as(algorithm.clone(), reader)?;
        let serial = u64::decode(reader)?;
        let cert_type = CertType::decode(reader)?;
        let key_id = position(reader)?;
        reader.drain_prefixed()?;
        let principals = position(reader)?;
        let principal_count = count_principals(reader)?;
        let principals_end = position(reader)?;
        let valid_after = u64::decode(reader)?;
        let valid_before = u64::decode(reader)?;

        let critical_start = position(reader)?;
        reader.drain_prefixed()?;
        let extensions_start = position(reader)?;
        reader.drain_prefixed()?;
        let reserved = position(reader)?;
        reader.drain_prefixed()?;
        let reserved_end = position(reader)?;
        let signature_key = decode_signature_key(reader)?;

        // The signature covers everything consumed through the signature key.
        let len = source.remaining_len() - reader.remaining_len();
        tbs.try_reserve_exact(len).map_err(encoding::Error::from)?;
        tbs.resize([prefix, len].checked_sum()?, 0);
        source.read(&mut tbs[prefix..])?;

        let cert = Self {
            public_key,
            serial,
            cert_type,
            principal_count,
            valid_after,
            valid_before,
            signature_key,
            tbs_certificate: tbs,
            offsets: TbsOffsets {
                nonce,
                nonce_end,
                key_id,
                principals,
                principals_end,
                critical_options: critical_start,
                extensions: extensions_start,
                reserved,
                reserved_end,
            },
            signature: reader.read_prefixed(Signature::decode)?,
            comment: Comment::default(),
            algorithm,
        };
        // The streaming pass checked lengths and bounded the number of names.
        // Check UTF-8 directly in the signed bytes before exposing infallible
        // accessors. Each principal has its own binary length prefix.
        let pos = &cert.offsets;
        str::from_utf8(cert.section(pos.key_id..pos.principals))?;
        let mut names = Decoder::from_bytes(cert.section(pos.principals..pos.principals_end))?;
        for _ in 0..principal_count {
            names.read_string_ref()?;
        }
        names.finish(())?;

        // Option names are text, but their payloads remain opaque.
        Options::from_bytes(cert.section(pos.critical_options..pos.extensions))?;
        Options::from_bytes(cert.section(pos.extensions..pos.reserved))?;
        Ok(cert)
    }
}

/// Stop before reading the first excess name, even when all names are empty.
fn count_principals(reader: &mut Decoder<impl Reader>) -> Result<usize> {
    reader.read_prefixed(|reader| {
        let mut count = 0;
        while !reader.is_finished() {
            if count == MAX_PRINCIPALS {
                return Err(Field::ValidPrincipals.invalid_error());
            }
            reader.drain_prefixed()?;
            count += 1;
        }
        Ok(count)
    })
}

/// From draft-ietf-sshm-cert-01 §2.1.1:
/// > Implementations MUST NOT accept certificate keys as CA keys
///
/// See: <https://www.ietf.org/archive/id/draft-ietf-sshm-cert-01.html#section-2.1.1>
fn decode_signature_key(reader: &mut Decoder<impl Reader>) -> Result<KeyData> {
    reader.read_prefixed(|reader| {
        let algorithm = Algorithm::decode(reader)?;

        if algorithm.certificate_subject().is_some() {
            return Err(Field::SignatureKey.invalid_error());
        }

        KeyData::decode_as(algorithm, reader)
    })
}

impl Decode for Certificate {
    type Error = Error;

    fn decode(reader: &mut Decoder<impl Reader>) -> Result<Self> {
        Self::decode_inner(None, reader)
    }
}

impl Encode for Certificate {
    fn encoded_len(&self) -> encoding::Result<usize> {
        [
            self.tbs_certificate.len(),
            self.signature.encoded_len_prefixed()?,
        ]
        .checked_sum()
    }

    fn encode(&self, writer: &mut impl Writer) -> encoding::Result<()> {
        writer.write(&self.tbs_certificate)?;
        self.signature.encode_prefixed(writer)
    }
}

impl Eq for Certificate {}

impl PartialEq for Certificate {
    fn eq(&self, other: &Self) -> bool {
        self.comparison_key() == other.comparison_key()
    }
}

impl Hash for Certificate {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.comparison_key().hash(state);
    }
}

impl Ord for Certificate {
    fn cmp(&self, other: &Self) -> Ordering {
        self.comparison_key().cmp(&other.comparison_key())
    }
}

impl PartialOrd for Certificate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl FromStr for Certificate {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::from_openssh(s)
    }
}

#[allow(
    clippy::to_string_trait_impl,
    reason = "`SshFormat` lacks `core::fmt` support"
)]
impl ToString for Certificate {
    fn to_string(&self) -> String {
        self.to_openssh().expect("SSH certificate encoding error")
    }
}

#[cfg(feature = "serde")]
impl<'de> Deserialize<'de> for Certificate {
    fn deserialize<D>(deserializer: D) -> core::result::Result<Self, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            let string = String::deserialize(deserializer)?;
            Self::from_openssh(&string).map_err(de::Error::custom)
        } else {
            let bytes = Vec::<u8>::deserialize(deserializer)?;
            Self::from_bytes(&bytes).map_err(de::Error::custom)
        }
    }
}

#[cfg(feature = "serde")]
impl Serialize for Certificate {
    fn serialize<S>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error>
    where
        S: ser::Serializer,
    {
        if serializer.is_human_readable() {
            self.to_openssh()
                .map_err(ser::Error::custom)?
                .serialize(serializer)
        } else {
            self.to_bytes()
                .map_err(ser::Error::custom)?
                .serialize(serializer)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Certificate, Decode, Decoder, Encode, KeyData, Result, Vec};

    const CRITICAL: &[u8] = b"\0\0\0\x01c\0\0\0\x05\0\0\0\x01x";
    const EXTENSIONS: &[u8] = b"\0\0\0\x01e\0\0\0\0";

    // Replace the nonce and all three adjacent strings. These examples exercise
    // parsing and comparison only, so the original signature no longer verifies.
    fn fixture(nonce: &[u8], reserved: &[u8]) -> Result<Vec<u8>> {
        let cert =
            Certificate::from_openssh(include_str!("../tests/examples/id_ed25519-cert.pub"))?;
        let wire = cert.to_bytes()?;
        let name = cert.algorithm().to_certificate_type().encoded_len()?;
        let key = name + cert.nonce().encoded_len()?;
        let ca = wire.len()
            - cert.signature().encoded_len_prefixed()?
            - cert.signature_key().encoded_len_prefixed()?;
        assert_eq!(&wire[ca - 12..ca], &[0; 12]);

        let mut bytes = wire[..name].to_vec();
        nonce.encode(&mut bytes)?;
        bytes.extend_from_slice(&wire[key..ca - 12]);
        CRITICAL.encode(&mut bytes)?;
        EXTENSIONS.encode(&mut bytes)?;
        reserved.encode(&mut bytes)?;
        bytes.extend_from_slice(&wire[ca..]);
        Ok(bytes)
    }

    fn check_sections(cert: &Certificate, reserved: &[u8]) {
        let pos = &cert.offsets;
        assert_eq!(cert.section(pos.critical_options..pos.extensions), CRITICAL);
        assert_eq!(cert.section(pos.extensions..pos.reserved), EXTENSIONS);
        assert_eq!(cert.section(pos.reserved..pos.reserved_end), reserved);
    }

    #[test]
    fn offsets_follow_the_signed_bytes() -> Result<()> {
        let bytes = fixture(b"nonce", &[0xff])?;
        let cert = Certificate::from_bytes(&bytes)?;
        // KeyData consumes the algorithm before calling Certificate::decode_as.
        let mut framed = bytes.encode_vec()?;
        framed.push(42);
        let mut reader = Decoder::from_bytes(&framed)?;
        let wrapped = reader.read_prefixed(KeyData::decode)?;
        assert_eq!(u8::decode(&mut reader)?, 42);
        let copy = wrapped.certificate().expect("embedded certificate").clone();
        drop(wrapped);
        assert_eq!(cert, copy);
        assert_eq!(copy.nonce(), b"nonce");
        assert_eq!(copy.key_id(), "ed25519");
        assert_eq!(copy.valid_principals(), ["host.example.com"]);
        assert_eq!(copy.to_bytes()?, bytes);
        check_sections(&copy, &[0xff]);
        Ok(())
    }

    #[test]
    fn certificate_algorithm_length() -> Result<()> {
        let cert =
            Certificate::from_openssh(include_str!("../tests/examples/id_ed25519-cert.pub"))?;
        let wire = cert.to_bytes()?;
        let body = &wire[cert.algorithm_id()?.encoded_len()?..];

        // Custom keys and Ed25519 both encode the subject key as one SSH string.
        // Replace only the identifier to exercise parsing and re-encoding.
        let domain = "@example.com";
        let name = "x".repeat(64 - domain.len());
        let id = format!("{name}-cert-v01{domain}");
        let mut bytes = id.encode_vec()?;
        bytes.extend_from_slice(body);
        let parsed = Certificate::from_bytes(&bytes)?;
        assert_eq!(parsed.algorithm_id()?, id);
        assert_eq!(parsed.algorithm().as_str(), format!("{name}{domain}"));
        assert_eq!(Certificate::from_openssh(&parsed.to_openssh()?)?, parsed);

        let mut oversized = format!("x{id}").encode_vec()?;
        oversized.extend_from_slice(body);
        assert_eq!(
            Certificate::from_bytes(&oversized),
            Err(encoding::Error::Length.into())
        );
        Ok(())
    }

    #[test]
    fn reject_mismatched_openssh_algorithm() {
        let original = include_str!("../tests/examples/id_ed25519-cert.pub");
        let changed = original.replacen("ssh-ed25519-", "ssh-rsa-", 1);
        assert_eq!(
            Certificate::from_openssh(&changed),
            Err(crate::Error::AlgorithmUnknown)
        );
    }

    #[test]
    fn reject_certificate_as_ca_before_reading_key_data() -> Result<()> {
        for id in [
            "ssh-ed25519-cert-v01@openssh.com",
            "custom-cert-v01@example.com",
        ] {
            let field = id.encode_vec()?.encode_vec()?;
            let mut reader = Decoder::from_bytes(&field)?;
            assert_eq!(
                super::decode_signature_key(&mut reader),
                Err(super::Field::SignatureKey.invalid_error())
            );
        }
        Ok(())
    }

    #[test]
    fn reject_invalid_certificate_text() -> Result<()> {
        let cert =
            Certificate::from_openssh(include_str!("../tests/examples/id_ed25519-cert.pub"))?;
        let pos = &cert.offsets;
        // The key ID has one length prefix. The first principal has two,
        // one for the list and one for the name itself.
        for index in [pos.key_id + 4, pos.principals + 8] {
            let mut wire = cert.to_bytes()?;
            wire[usize::try_from(index).expect("fixture offset")] = 0xff;
            assert_eq!(
                Certificate::from_bytes(&wire),
                Err(encoding::Error::CharacterEncoding.into())
            );
        }

        // The first name must fit inside the outer string.
        let mut wire = cert.to_bytes()?;
        wire[usize::try_from(pos.principals + 4).expect("fixture offset")] = 1;
        assert_eq!(
            Certificate::from_bytes(&wire),
            Err(encoding::Error::Length.into())
        );
        Ok(())
    }

    #[test]
    fn order_by_contents_before_length() -> Result<()> {
        let cert = |n: &[u8], r: &[u8]| Certificate::from_bytes(&fixture(n, r)?);
        assert!(cert(b"aa", b"")? < cert(b"b", b"")?);
        assert!(cert(b"", b"aa")? < cert(b"", b"b")?);
        Ok(())
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn builder_records_the_same_offsets() -> Result<()> {
        let key = crate::PrivateKey::from_openssh(include_str!("../tests/examples/id_ed25519"))?;
        let mut builder = super::Builder::new(b"n".as_slice(), key.public_key(), 0, 1)?;
        builder
            .key_id("id")?
            .valid_principal("bob")?
            .valid_principal("")?
            .valid_principal("alice")?
            .valid_principal("alice")?
            .critical_option_data("c", "x".encode_vec()?)?
            .extension_data("e", [])?;
        let built = builder.sign(&key)?;
        let decoded = Certificate::from_openssh(&built.to_openssh()?)?;
        assert_eq!(built, decoded);
        for cert in [&built, &decoded] {
            assert_eq!(cert.nonce(), b"n");
            assert_eq!(cert.key_id(), "id");
            let names = cert.valid_principals();
            assert_eq!(names, ["bob", "", "alice", "alice"]);
            assert_ne!(names, ["bob"]);
            assert!(names.contains("bob"));
            assert!(!names.contains("Bob"));
            assert_eq!(names.get(4), None);
            let mut iter = names.into_iter();
            assert_eq!(iter.next(), Some("bob"));
            assert_eq!(iter.len(), 3);
            assert!(iter.eq(["", "alice", "alice"]));

            // Both paths must return slices of the certificate's own buffer.
            let signed = cert.tbs_certificate.as_ptr_range();
            assert!(signed.contains(&cert.key_id().as_ptr()));
            for name in names {
                assert!(signed.contains(&name.as_ptr()));
            }
            check_sections(cert, &[]);
        }
        Ok(())
    }
}
