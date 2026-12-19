//! Shared ML-DSA key and signature storage.

#[cfg(not(any(feature = "ed25519", feature = "p384", feature = "mldsa-standalone")))]
compile_error!("the `mldsa` feature requires `ed25519`, `p384`, or `mldsa-standalone`");

#[cfg(not(feature = "alloc"))]
mod signature_data;
#[cfg(feature = "mldsa-standalone")]
mod standalone;

#[cfg(not(feature = "alloc"))]
pub(crate) use signature_data::SignatureData;
#[cfg(feature = "mldsa-standalone")]
pub use standalone::{MlDsaKeypair, MlDsaPublicKey};

use ml_dsa::{EncodedVerifyingKey, MlDsaParams};

#[cfg(feature = "alloc")]
pub(crate) type PublicKeyBytes<P> = alloc::boxed::Box<EncodedVerifyingKey<P>>;
#[cfg(not(feature = "alloc"))]
pub(crate) type PublicKeyBytes<P> = EncodedVerifyingKey<P>;

pub(crate) fn derive_public_key<P: MlDsaParams>(seed: &ml_dsa::Seed) -> PublicKeyBytes<P> {
    let key = ml_dsa::SigningKey::<P>::from_seed(seed);
    #[cfg(feature = "alloc")]
    {
        key.as_ref().encode().into()
    }
    #[cfg(not(feature = "alloc"))]
    {
        signature::Keypair::verifying_key(&key).encode()
    }
}
