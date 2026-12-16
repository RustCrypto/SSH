//! ML-DSA-44/Ed25519 composite keys and signatures.

mod keys;

pub use keys::{MlDsa44Ed25519Keypair, MlDsa44Ed25519PrivateKey, MlDsa44Ed25519PublicKey};

use super::CompositeMessage;
use crate::{Algorithm, Error, Result, Signature};
use encoding::Writer;
use ml_dsa::{EncodedSignature, MlDsa44};
use rand_core::TryCryptoRng;
use signature::{RandomizedSigner, Signer, Verifier};

const LABEL: &[u8] = b"COMPSIG-MLDSA44-Ed25519-SHA512";

/// SSH encodes this pair as the raw ML-DSA signature followed by the raw Ed25519 signature.
fn encode_signature(
    (pq, ed25519): (ml_dsa::Signature<MlDsa44>, ed25519_dalek::Signature),
) -> Result<Signature> {
    Signature::new_with(
        Algorithm::MlDsa44Ed25519,
        MlDsa44Ed25519PublicKey::SIGNATURE_SIZE,
        |out| {
            out.write(&pq.encode())?;
            out.write(&ed25519.to_bytes())
        },
    )
}

impl MlDsa44Ed25519Keypair {
    fn sign_with_ctx(&self, msg: &[u8], ctx: &[u8]) -> Result<Signature> {
        let message = CompositeMessage::new(LABEL, msg, ctx)?;
        let pq = ml_dsa::SigningKey::<MlDsa44>::from_seed(self.private().mldsa());
        let classical = ed25519_dalek::SigningKey::from(self.private().ed25519());
        encode_signature(message.sign(pq.expanded_key(), &classical)?)
    }
}

impl Signer<Signature> for MlDsa44Ed25519Keypair {
    fn try_sign(&self, msg: &[u8]) -> signature::Result<Signature> {
        Ok(self.sign_with_ctx(msg, &[])?)
    }
}

impl RandomizedSigner<Signature> for MlDsa44Ed25519Keypair {
    fn try_sign_with_rng<R: TryCryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        msg: &[u8],
    ) -> signature::Result<Signature> {
        let message = CompositeMessage::new(LABEL, msg, &[])?;
        let pq = ml_dsa::SigningKey::<MlDsa44>::from_seed(self.private().mldsa());
        let classical = ed25519_dalek::SigningKey::from(self.private().ed25519());
        let signatures = message.sign_with_rng(pq.expanded_key(), &classical, rng)?;
        Ok(encode_signature(signatures)?)
    }
}

impl MlDsa44Ed25519PublicKey {
    fn verify_with_ctx(&self, msg: &[u8], ctx: &[u8], bytes: &[u8]) -> Result<()> {
        if bytes.len() != Self::SIGNATURE_SIZE {
            return Err(Error::Signature);
        }

        let message = CompositeMessage::new(LABEL, msg, ctx)?;
        let (pq_sig, ed25519_sig) = bytes.split_at(size_of::<EncodedSignature<MlDsa44>>());
        let pq_sig =
            ml_dsa::Signature::<MlDsa44>::try_from(pq_sig).map_err(|_| Error::Signature)?;
        let ed25519_sig =
            ed25519_dalek::Signature::from_slice(ed25519_sig).map_err(|_| Error::Signature)?;
        let pq = ml_dsa::VerifyingKey::<MlDsa44>::decode(self.mldsa());
        message.verify(
            &pq,
            &pq_sig,
            || ed25519_dalek::VerifyingKey::try_from(self.ed25519()),
            &ed25519_sig,
        )
    }
}

impl Verifier<Signature> for MlDsa44Ed25519PublicKey {
    fn verify(&self, msg: &[u8], signature: &Signature) -> signature::Result<()> {
        if signature.algorithm() != self.algorithm() {
            return Err(Error::Signature.into());
        }
        Ok(self.verify_with_ctx(msg, &[], signature.as_bytes())?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Known-answer vectors from `draft-ietf-lamps-pq-composite-sigs`, as shipped in OpenSSH's
    /// `regress/unittests/crypto/testdata`.
    const KAT_M: &[u8] = include_bytes!("../../tests/examples/mldsa44_ed25519_kat_m.bin");
    const KAT_CTX: &[u8] = include_bytes!("../../tests/examples/mldsa44_ed25519_kat_ctx.bin");
    const KAT_PK: &[u8] = include_bytes!("../../tests/examples/mldsa44_ed25519_kat_pk.bin");
    const KAT_SK: &[u8] = include_bytes!("../../tests/examples/mldsa44_ed25519_kat_sk.bin");
    const KAT_S: &[u8] = include_bytes!("../../tests/examples/mldsa44_ed25519_kat_s.bin");
    const KAT_S_WITH_CONTEXT: &[u8] =
        include_bytes!("../../tests/examples/mldsa44_ed25519_kat_s_with_context.bin");

    fn kat_public_key() -> MlDsa44Ed25519PublicKey {
        MlDsa44Ed25519PublicKey::new(KAT_PK).expect("KAT public key should parse")
    }

    fn kat_keypair() -> MlDsa44Ed25519Keypair {
        MlDsa44Ed25519Keypair::from_seed(KAT_SK.try_into().expect("KAT private key is 64 bytes"))
            .expect("KAT private key should expand")
    }

    /// The published vectors pin the encoded key and signature lengths.
    #[test]
    fn kat_sizes() {
        assert_eq!(MlDsa44Ed25519PublicKey::BYTE_SIZE, KAT_PK.len());
        assert_eq!(MlDsa44Ed25519PrivateKey::BYTE_SIZE, KAT_SK.len());
        assert_eq!(MlDsa44Ed25519PublicKey::SIGNATURE_SIZE, KAT_S.len());
        assert_eq!(KAT_S_WITH_CONTEXT.len(), KAT_S.len());
    }

    /// Expanding the two seeds must reproduce the published public key exactly. This pins the
    /// concatenation order and the seed split.
    #[test]
    fn kat_key_expansion() {
        use encoding::Encode;

        assert_eq!(*kat_keypair().public(), kat_public_key());
        let mut encoded = [0; 4 + KAT_PK.len()];
        kat_public_key()
            .encode(&mut encoded.as_mut_slice())
            .unwrap();
        assert_eq!(&encoded[4..], KAT_PK);
    }

    #[test]
    fn kat_verify_without_context() {
        kat_public_key()
            .verify_with_ctx(KAT_M, &[], KAT_S)
            .expect("KAT signature should verify");
    }

    #[test]
    fn kat_verify_with_context() {
        kat_public_key()
            .verify_with_ctx(KAT_M, KAT_CTX, KAT_S_WITH_CONTEXT)
            .expect("KAT signature should verify");
    }

    #[test]
    fn kat_context_is_bound() {
        let public = kat_public_key();
        assert!(public.verify_with_ctx(KAT_M, KAT_CTX, KAT_S).is_err());
        assert!(
            public
                .verify_with_ctx(KAT_M, &[], KAT_S_WITH_CONTEXT)
                .is_err()
        );
    }

    #[test]
    fn kat_both_signature_components_must_verify() {
        let public = kat_public_key();
        let mut mixed: [u8; KAT_S.len()] = KAT_S.try_into().unwrap();
        let split = mixed.len() - ed25519_dalek::SIGNATURE_LENGTH;
        mixed[split..].copy_from_slice(&KAT_S_WITH_CONTEXT[split..]);

        // Only ML-DSA is valid with an empty context. Only Ed25519 is valid with KAT_CTX.
        assert!(public.verify_with_ctx(KAT_M, &[], &mixed).is_err());
        assert!(public.verify_with_ctx(KAT_M, KAT_CTX, &mixed).is_err());
    }

    #[test]
    fn deterministic_ssh_signature_is_stable() {
        use sha2::{Digest, Sha256};

        // Digest of the deterministic signature produced by the original composite signer.
        let signature = kat_keypair().sign_with_ctx(KAT_M, &[]).unwrap();
        assert_eq!(
            Sha256::digest(signature.as_bytes()).as_slice(),
            hex_literal::hex!("911a3b7d12da493561f37234b0f21c2b3edf5d03c01d858a4dbb31ad85e60211")
        );
    }

    #[test]
    fn round_trip() {
        let keypair = kat_keypair();

        for ctx in [&[][..], KAT_CTX] {
            let signature = keypair
                .sign_with_ctx(KAT_M, ctx)
                .expect("signing should succeed");

            keypair
                .public()
                .verify_with_ctx(KAT_M, ctx, signature.as_bytes())
                .expect("own signature should verify");
        }
    }

    #[test]
    fn randomized_signatures_verify_and_differ() {
        use signature::{RandomizedSigner, Verifier};

        let keypair = kat_keypair();

        let first = keypair
            .try_sign_with_rng(&mut getrandom::SysRng, KAT_M)
            .unwrap();
        let second = keypair
            .try_sign_with_rng(&mut getrandom::SysRng, KAT_M)
            .unwrap();

        assert_ne!(first, second);
        keypair.public().verify(KAT_M, &first).unwrap();
        keypair.public().verify(KAT_M, &second).unwrap();
    }

    #[test]
    fn tampered_message_is_rejected() {
        let mut msg: [u8; KAT_M.len()] = KAT_M.try_into().unwrap();
        msg[0] ^= 1;
        assert!(kat_public_key().verify_with_ctx(&msg, &[], KAT_S).is_err());
    }

    #[test]
    fn wrong_signature_length_is_rejected() {
        let public = kat_public_key();
        assert!(
            public
                .verify_with_ctx(KAT_M, &[], &KAT_S[..KAT_S.len() - 1])
                .is_err()
        );
        assert!(public.verify_with_ctx(KAT_M, &[], &[]).is_err());
    }

    #[test]
    fn wrong_public_key_length_is_rejected() {
        assert!(MlDsa44Ed25519PublicKey::new(&KAT_PK[..KAT_PK.len() - 1]).is_err());
        assert!(MlDsa44Ed25519PublicKey::new([]).is_err());
    }

    /// A `string` whose length prefix does not match the composite key size must be rejected, not
    /// truncated to the first [`MlDsa44Ed25519PublicKey::BYTE_SIZE`] bytes.
    #[test]
    fn wrong_encoded_length_is_rejected() {
        use encoding::{Decode, Decoder, Encode};

        let mut encoded = [0; 4 + KAT_PK.len() + 1];
        KAT_PK.encode(&mut encoded.as_mut_slice()).unwrap();

        assert!(
            MlDsa44Ed25519PublicKey::decode(
                &mut Decoder::from_bytes(&encoded[..4 + KAT_PK.len()]).unwrap()
            )
            .is_ok()
        );

        // Grow the length prefix to cover the trailing byte.
        let len = u32::try_from(KAT_PK.len() + 1).unwrap();
        encoded[..4].copy_from_slice(&len.to_be_bytes());

        assert!(
            MlDsa44Ed25519PublicKey::decode(&mut Decoder::from_bytes(&encoded).unwrap()).is_err()
        );
    }

    /// The seed pair must round-trip through the concatenated encoding.
    #[test]
    fn private_key_bytes_round_trip() {
        let keypair = kat_keypair();
        assert_eq!(keypair.private().to_bytes(), KAT_SK);
        assert_eq!(
            MlDsa44Ed25519PrivateKey::from_bytes(&keypair.private().to_bytes()).unwrap(),
            *keypair.private()
        );
    }
}
