//! Key generation for both SSH composite signature algorithms.

#![cfg(all(feature = "mldsa", any(feature = "ed25519", feature = "p384")))]

use core::fmt::Debug;
use ssh_key::{
    Generate,
    rand_core::{TryCryptoRng, TryRng, utils::next_word_via_fill},
};
use std::io::{self, Read};

/// Supply fixture bytes and fail as soon as the requested bytes run out.
struct FixtureRng<'a>(&'a [u8]);

impl TryRng for FixtureRng<'_> {
    type Error = io::Error;

    fn try_next_u32(&mut self) -> io::Result<u32> {
        next_word_via_fill(self)
    }

    fn try_next_u64(&mut self) -> io::Result<u64> {
        next_word_via_fill(self)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> io::Result<()> {
        self.0.read_exact(dst)
    }
}

impl TryCryptoRng for FixtureRng<'_> {}

fn check_rng_errors<T: Generate + Debug>() {
    // Fail first on the ML-DSA seed, then after supplying the entire seed.
    for bytes in [&[][..], &[0; 32][..]] {
        let err = T::try_generate_from_rng(&mut FixtureRng(bytes)).expect_err("insufficient bytes");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }
}

#[cfg(feature = "ed25519")]
#[test]
fn mldsa44_ed25519() {
    use ssh_key::private::{MlDsa44Ed25519Keypair, MlDsa44Ed25519PrivateKey};

    check_rng_errors::<MlDsa44Ed25519PrivateKey>();
    check_rng_errors::<MlDsa44Ed25519Keypair>();

    let mut seed = [42; MlDsa44Ed25519PrivateKey::BYTE_SIZE];
    seed[32..].fill(7);
    let pair = MlDsa44Ed25519Keypair::try_generate_from_rng(&mut FixtureRng(&seed))
        .expect("two complete seeds");
    assert_eq!(pair, MlDsa44Ed25519Keypair::from_seed(&seed));
    assert_eq!(pair.private().public_key(), *pair.public());
    assert!(MlDsa44Ed25519PrivateKey::try_from(&seed[..63]).is_err());
}

#[cfg(feature = "p384")]
#[test]
fn mldsa87_p384() {
    use chacha20::{ChaCha8Rng, rand_core::SeedableRng};
    use ssh_key::private::{MlDsa87P384Keypair, MlDsa87P384PrivateKey};

    check_rng_errors::<MlDsa87P384PrivateKey>();
    check_rng_errors::<MlDsa87P384Keypair>();

    let mut rng = ChaCha8Rng::from_seed([3; 32]);
    let pair = MlDsa87P384Keypair::generate_from_rng(&mut rng);
    assert_eq!(pair.private().public_key(), *pair.public());

    let mut seed = [0; MlDsa87P384PrivateKey::BYTE_SIZE];
    seed[..32].copy_from_slice(pair.private().mldsa());
    assert!(matches!(
        MlDsa87P384Keypair::from_seed(&seed),
        Err(ssh_key::Error::Crypto)
    ));
    seed[32..].copy_from_slice(&pair.private().p384().to_bytes());
    assert_eq!(
        MlDsa87P384Keypair::from_seed(&seed).expect("valid scalar"),
        pair
    );
}
