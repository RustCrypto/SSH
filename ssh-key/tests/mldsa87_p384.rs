//! ML-DSA-87/P-384 composite keys and signatures.

#![cfg(all(feature = "unstable-mldsa", feature = "p384"))]
#![allow(clippy::unwrap_used, reason = "tests")]

use chacha20::{ChaCha8Rng, rand_core::SeedableRng};
use hex_literal::hex;
use signature::{RandomizedSigner, Signer, Verifier};
use ssh_key::{
    Algorithm, Fingerprint, HashAlg, LineEnding, PrivateKey, PublicKey, Signature,
    encoding::{Decode, Decoder, Encode},
    private::{KeypairData, MlDsa87P384Keypair, MlDsa87P384PrivateKey},
};

const ALGORITHM: Algorithm = Algorithm::MlDsa87P384;
const PQ_SIG_LEN: usize = 4627;

fn keypair(seed: [u8; 32], d: [u8; 48]) -> MlDsa87P384Keypair {
    MlDsa87P384PrivateKey::new(seed.into(), p384::SecretKey::from_bytes(&d.into()).unwrap()).into()
}

fn encode(value: &impl Encode) -> Vec<u8> {
    let mut bytes = vec![0; value.encoded_len().unwrap()];
    let mut out = bytes.as_mut_slice();
    value.encode(&mut out).unwrap();
    assert!(out.is_empty());
    bytes
}

#[test]
fn ssh_draft_example_key() {
    // draft-ietf-sshm-composite-sigs-01, "Example key" and section 6 (SSHFP).
    let seed = hex!("6892e5d6802b31b0f8e2f1ff554184aa0f2c54688da7596c12c555617e7c8e54");
    let d = hex!(
        "95374a69aad621a53534d711fc4c394ba4303529982091bfd21ac46a4892a2e34da5e4378a0c3851da644e19be64e6d2"
    );
    let pair = keypair(seed, d);
    assert_eq!(
        encode(pair.private()),
        [&[0, 0, 0, 85][..], &seed, &[0, 0, 0, 49, 0], &d].concat()
    );
    let key = PrivateKey::from(pair);
    assert_eq!(
        key.fingerprint(HashAlg::Sha256),
        Fingerprint::Sha256(hex!(
            "db7feec102ec9bad805f2a068069c5a324ab928e9bca04ce20c4742c9b893cdd"
        ))
    );
    let mut buf = [0; 8192];
    let public = key.public_key().encode_openssh(&mut buf).unwrap();
    assert!(public.starts_with("ssh-mldsa87-p384 "));
    assert_eq!(&PublicKey::from_openssh(public).unwrap(), key.public_key());
    let private = key.encode_openssh(LineEnding::LF, &mut buf).unwrap();
    assert_eq!(PrivateKey::from_openssh(private).unwrap(), key);
}

#[test]
fn rfc10073_signature() {
    // RFC 10073, Appendix E, id-MLDSA87-ECDSA-P384-SHA512, empty context.
    // The fixture retains the ML-DSA bytes and encodes the two DER INTEGERs as SSH mpints.
    let key = keypair(
        hex!("c820546550a403a52225825d612f205ec4501276cf1996efbd541679613d5283"),
        hex!(
            "482985a168faf19aff28218f87f5bdc90c22bf4fd26b41c8a8a858740d12e4db782a0f858dc6468d424d2b7692c6d18f"
        ),
    );
    let bytes = include_bytes!("examples/mldsa87_p384_rfc10073_sig.bin");
    let sig = Signature::new(ALGORITHM, bytes.as_slice()).unwrap();
    assert_eq!(Signature::try_from(encode(&sig).as_slice()).unwrap(), sig);
    let msg = b"The quick brown fox jumps over the lazy dog.";
    key.as_ref().verify(msg, &sig).unwrap();

    // Swap just the classical component. Exactly one component is valid for either message.
    let other_msg = b"other message";
    let other: Signature = key.sign(other_msg);
    let mixed = [&bytes[..PQ_SIG_LEN], &other.as_bytes()[PQ_SIG_LEN..]].concat();
    let mixed = Signature::new(ALGORITHM, mixed.as_slice()).unwrap();
    assert!(key.as_ref().verify(msg, &mixed).is_err());
    assert!(key.as_ref().verify(other_msg, &mixed).is_err());

    for malformed in [
        &bytes[..PQ_SIG_LEN - 1],
        &bytes[..bytes.len() - 1],
        &[bytes.as_slice(), &[0]].concat(),
        &[&bytes[..PQ_SIG_LEN], &[0, 0, 0, 1, 0x80, 0, 0, 0, 1, 1]].concat(),
    ] {
        assert!(Signature::new(ALGORITHM, malformed).is_err());
    }
}

#[test]
fn maximum_canonical_signature_fits() {
    // Both 48-byte scalars have the high bit set, requiring a sign byte in each mpint.
    let mut bytes = [0; PQ_SIG_LEN + 2 * (4 + 49)];
    for mpint in bytes[PQ_SIG_LEN..].chunks_exact_mut(4 + 49) {
        mpint[..4].copy_from_slice(&49u32.to_be_bytes());
        mpint[5] = 0x80;
    }
    let sig = Signature::new(ALGORITHM, bytes.as_slice()).unwrap();
    assert_eq!(Signature::try_from(encode(&sig).as_slice()).unwrap(), sig);
}

#[test]
fn private_scalar_and_public_key_validation() {
    // Positive mpints may be shorter than the curve's field width.
    let mut scalar = [0; 48];
    scalar[47] = 0x80;
    let pair = keypair([42; 32], scalar);
    let raw = encode(pair.private());
    assert_eq!(&raw[36..], &[0, 0, 0, 2, 0, 0x80]);
    let decode = |bytes: &[u8]| MlDsa87P384PrivateKey::decode(&mut Decoder::new(bytes).unwrap());
    assert_eq!(decode(&raw).unwrap(), *pair.private());
    let mut zero = raw;
    zero[41] = 0;
    assert!(decode(&zero).is_err());

    let wire = encode(&KeypairData::from(pair));
    let decode_key = |bytes: &[u8]| KeypairData::decode(&mut Decoder::new(bytes).unwrap());
    let mut mismatched = wire.clone();
    *mismatched.last_mut().unwrap() = 0x81;
    assert!(decode_key(&mismatched).is_err());

    // Replace Q with the uncompressed encoding of (0, 0).
    let mut off_curve = wire;
    let point = 4 + ALGORITHM.as_str().len() + 4 + 2592 + 4;
    off_curve[point + 1..point + 97].fill(0);
    assert!(decode_key(&off_curve).is_err());
}

#[test]
fn generated_keys_sign() {
    let mut rng = ChaCha8Rng::from_seed([3; 32]);
    let subject = PrivateKey::random(&mut rng, ALGORITHM).unwrap();
    let msg = b"signed by the subject";
    let pair = subject.key_data().mldsa87_p384().unwrap();
    let hedged: Signature = pair.try_sign_with_rng(&mut rng, msg).unwrap();
    assert_ne!(hedged, pair.sign(msg));
    subject
        .public_key()
        .key_data()
        .verify(msg, &hedged)
        .unwrap();
}

#[cfg(feature = "alloc")]
#[test]
fn generated_keys_sign_sshsigs_and_certificates() {
    use ssh_key::{Certificate, certificate::Builder};

    let mut rng = ChaCha8Rng::from_seed([3; 32]);
    let ca = PrivateKey::random(&mut rng, ALGORITHM).unwrap();
    let subject = PrivateKey::random(&mut rng, ALGORITHM).unwrap();
    let msg = b"signed by the subject";
    let sig = subject.sign("test", HashAlg::Sha256, msg).unwrap();
    subject.public_key().verify("test", msg, &sig).unwrap();

    let mut builder = Builder::new([0; 32], subject.public_key(), 10, 20).unwrap();
    builder.valid_principal("user").unwrap();
    let cert = builder.sign(&ca).unwrap();
    let text = cert.to_openssh().unwrap();
    assert!(text.starts_with("ssh-mldsa87-p384-cert "));
    let cert = Certificate::from_openssh(&text).unwrap();
    assert_eq!(cert.public_key(), subject.public_key().key_data());
    cert.validate_at(15, &[ca.fingerprint(HashAlg::Sha256)])
        .unwrap();
}
