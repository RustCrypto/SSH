//! ML-DSA-87/ECDSA P-384 composite keys and signatures.

mod keys;

pub use keys::{MlDsa87P384Keypair, MlDsa87P384PrivateKey, MlDsa87P384PublicKey};

use super::CompositeMessage;
use crate::{
    Algorithm, Error, Result, Signature,
    signature::{encode_ecdsa_components, p384_signature_from_openssh_bytes},
};
use alloc::vec::Vec;
use ml_dsa::{EncodedSignature, MlDsa87};
use p384::ecdsa;
use rand_core::TryCryptoRng;
use signature::{RandomizedSigner, Signer, Verifier};

const LABEL: &[u8] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";

fn encode_signature(
    (pq, classical): (ml_dsa::Signature<MlDsa87>, ecdsa::Signature),
) -> Result<Signature> {
    // Each mpint has a four-byte length and at most one sign byte.
    let mut bytes = Vec::with_capacity(size_of::<EncodedSignature<MlDsa87>>() + 2 * (4 + 1 + 48));
    bytes.extend_from_slice(&pq.encode());
    let (r, s) = classical.split_bytes();
    encode_ecdsa_components(&mut bytes, &r, &s)?;
    Signature::new(Algorithm::MlDsa87P384, bytes)
}

impl Signer<Signature> for MlDsa87P384Keypair {
    fn try_sign(&self, msg: &[u8]) -> signature::Result<Signature> {
        let message = CompositeMessage::new(LABEL, msg, &[])?;
        let pq = ml_dsa::SigningKey::<MlDsa87>::from_seed(&self.private().mldsa);
        let classical = ecdsa::SigningKey::from(&self.private().p384);
        let signatures = message.sign(pq.expanded_key(), &classical)?;
        Ok(encode_signature(signatures)?)
    }
}

impl RandomizedSigner<Signature> for MlDsa87P384Keypair {
    fn try_sign_with_rng<R: TryCryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        msg: &[u8],
    ) -> signature::Result<Signature> {
        let message = CompositeMessage::new(LABEL, msg, &[])?;
        let pq = ml_dsa::SigningKey::<MlDsa87>::from_seed(&self.private().mldsa);
        let classical = ecdsa::SigningKey::from(&self.private().p384);
        let signatures = message.sign_with_rng(pq.expanded_key(), &classical, rng)?;
        Ok(encode_signature(signatures)?)
    }
}

impl Verifier<Signature> for MlDsa87P384PublicKey {
    fn verify(&self, msg: &[u8], signature: &Signature) -> signature::Result<()> {
        if signature.algorithm() != self.algorithm() {
            return Err(Error::Signature.into());
        }
        let (pq, classical) = signature
            .as_bytes()
            .split_at_checked(size_of::<EncodedSignature<MlDsa87>>())
            .ok_or(Error::Signature)?;
        let pq = ml_dsa::Signature::<MlDsa87>::try_from(pq).map_err(|_| Error::Signature)?;
        let classical = p384_signature_from_openssh_bytes(classical)?;
        let message = CompositeMessage::new(LABEL, msg, &[])?;
        Ok(message.verify(
            &ml_dsa::VerifyingKey::<MlDsa87>::decode(&self.mldsa),
            &pq,
            || Ok(ecdsa::VerifyingKey::from_sec1_point(&self.p384)?),
            &classical,
        )?)
    }
}
