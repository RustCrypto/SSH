//! Unix timestamps.

use crate::{Error, Result};
use core::fmt;
use core::fmt::Formatter;
use encoding::{Decode, Encode};

#[cfg(feature = "std")]
use {
    core::time::Duration,
    std::time::{SystemTime, UNIX_EPOCH},
};

/// Maximum allowed value for a Unix timestamp.
#[allow(clippy::as_conversions, reason = "constant")]
pub(super) const MAX_SECS: u64 = i64::MAX as u64;

/// Sentinel value meaning "no expiry" per OpenSSH draft-ietf-sshm-cert.
/// When `valid_before` is set to this value, the certificate never expires.
pub(super) const FOREVER_SECS: u64 = u64::MAX;

/// Unix timestamps as used in OpenSSH certificates.
#[derive(Copy, Clone, Decode, Encode, Eq, PartialEq, PartialOrd, Ord)]
#[ssh(crate = encoding, error = Error, try_new = Self::new)]
pub(super) struct UnixTime {
    /// Number of seconds since the Unix epoch.
    /// `u64::MAX` (FOREVER_SECS) is preserved as-is for round-trip encoding.
    secs: u64,

    /// System time corresponding to this Unix timestamp.
    /// For FOREVER_SECS, this is capped at MAX_SECS to keep a valid SystemTime.
    #[cfg(feature = "std")]
    #[ssh(skip)]
    time: SystemTime,
}

impl UnixTime {
    /// Create a new Unix timestamp.
    ///
    /// `secs` is the number of seconds since the Unix epoch and must be less
    /// than or equal to `i64::MAX`, or `u64::MAX` (the OpenSSH "no expiry"
    /// sentinel defined in draft-ietf-sshm-cert).
    #[cfg(not(feature = "std"))]
    pub(super) fn new(secs: u64) -> Result<Self> {
        if secs == FOREVER_SECS || secs <= MAX_SECS {
            Ok(Self { secs })
        } else {
            Err(Error::Time)
        }
    }

    /// Create a new Unix timestamp.
    ///
    /// This version requires `std` and ensures there's a valid `SystemTime`
    /// representation with an infallible conversion (which also improves the
    /// `Debug` output).
    ///
    /// `u64::MAX` is the OpenSSH "no expiry" sentinel (draft-ietf-sshm-cert) and
    /// is accepted; its `SystemTime` representation is capped at `MAX_SECS`.
    #[cfg(feature = "std")]
    pub(super) fn new(secs: u64) -> Result<Self> {
        // u64::MAX is OpenSSH's sentinel for "certificate never expires".
        // Cap the SystemTime representation at MAX_SECS so it remains valid,
        // but preserve the original secs value for encoding round-trips.
        let time_secs = if secs == FOREVER_SECS { MAX_SECS } else { secs };

        if time_secs > MAX_SECS {
            return Err(Error::Time);
        }

        match UNIX_EPOCH.checked_add(Duration::from_secs(time_secs)) {
            Some(time) => Ok(Self { secs, time }),
            None => Err(Error::Time),
        }
    }

    /// Get the current time as a Unix timestamp.
    #[cfg(all(feature = "sha2", feature = "std"))]
    pub(super) fn now() -> Result<Self> {
        SystemTime::now().try_into()
    }
}

impl From<UnixTime> for u64 {
    fn from(unix_time: UnixTime) -> u64 {
        unix_time.secs
    }
}

#[cfg(feature = "std")]
impl From<UnixTime> for SystemTime {
    fn from(unix_time: UnixTime) -> SystemTime {
        unix_time.time
    }
}

impl TryFrom<u64> for UnixTime {
    type Error = Error;

    fn try_from(unix_secs: u64) -> Result<UnixTime> {
        Self::new(unix_secs)
    }
}

#[cfg(feature = "std")]
impl TryFrom<SystemTime> for UnixTime {
    type Error = Error;

    fn try_from(time: SystemTime) -> Result<UnixTime> {
        Self::new(time.duration_since(UNIX_EPOCH)?.as_secs())
    }
}

impl fmt::Debug for UnixTime {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.secs)
    }
}

#[cfg(test)]
mod tests {
    use super::{FOREVER_SECS, MAX_SECS, UnixTime};
    use crate::{Error, Result};
    use encoding::{Decode, Decoder, Encode};

    #[test]
    fn new_with_max_secs() {
        assert!(UnixTime::new(MAX_SECS).is_ok());
    }

    #[test]
    fn over_max_secs_returns_error() -> Result<()> {
        assert_eq!(UnixTime::new(MAX_SECS + 1), Err(Error::Time));
        let bytes = (MAX_SECS + 1).to_be_bytes();
        let mut reader = Decoder::from_bytes(&bytes)?;
        assert_eq!(UnixTime::decode(&mut reader), Err(Error::Time));
        Ok(())
    }

    #[test]
    fn new_with_forever_secs_is_ok() {
        // u64::MAX is the OpenSSH "no expiry" sentinel and must be accepted
        assert!(UnixTime::new(FOREVER_SECS).is_ok());
    }

    #[test]
    fn forever_secs_preserves_raw_value() -> Result<()> {
        let bytes = FOREVER_SECS.to_be_bytes();
        let mut reader = Decoder::from_bytes(&bytes)?;
        let time = UnixTime::decode(&mut reader)?;
        reader.finish(())?;
        assert_eq!(u64::from(time), FOREVER_SECS);
        assert_eq!(time.encoded_len()?, bytes.len());
        assert_eq!(time.encode_vec()?, bytes);
        #[cfg(feature = "std")]
        assert_eq!(time.time, UnixTime::new(MAX_SECS)?.time);
        Ok(())
    }

    #[test]
    fn forever_secs_greater_than_any_normal_timestamp() {
        let forever = UnixTime::new(FOREVER_SECS).unwrap();
        let now = UnixTime::new(MAX_SECS).unwrap();
        assert!(forever > now);
    }
}
