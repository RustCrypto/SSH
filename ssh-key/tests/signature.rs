//! Raw signature construction with and without heap allocation.

#![cfg(any(feature = "alloc", feature = "mldsa"))]

use ssh_key::{Algorithm, Result, Signature};

// Enabling `alloc` must preserve the constructor's function pointer type.
const _: fn(Algorithm, &[u8]) -> Result<Signature> = Signature::new;

#[test]
fn from_slice() -> Result<()> {
    let bytes = [42; 64];
    let signature = Signature::new(Algorithm::Ed25519, &bytes)?;
    assert_eq!(signature.algorithm(), Algorithm::Ed25519);
    assert_eq!(signature.as_bytes(), bytes);
    assert!(Signature::new(Algorithm::Ed25519, &bytes[..63]).is_err());
    Ok(())
}

#[cfg(feature = "alloc")]
#[test]
fn from_vec_reuses_allocation() -> Result<()> {
    let bytes = vec![42; 64];
    let ptr = bytes.as_ptr();
    let signature = Signature::from_vec(Algorithm::Ed25519, bytes)?;
    assert_eq!(signature.as_bytes().as_ptr(), ptr);
    assert_eq!(signature, Signature::new(Algorithm::Ed25519, &[42; 64])?);
    assert!(Signature::from_vec(Algorithm::Ed25519, vec![42; 63]).is_err());
    Ok(())
}
