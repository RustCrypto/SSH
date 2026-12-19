//! Standalone ML-DSA keys, SSHSIG signatures, and SSH certificates.

#![cfg(feature = "mldsa-standalone")]
#![allow(clippy::unwrap_used, reason = "tests")]

use chacha20::{ChaCha8Rng, rand_core::SeedableRng};
use ssh_key::{Algorithm, LineEnding, PrivateKey, PublicKey};

const ALGORITHMS: [(Algorithm, &str); 3] = [
    (Algorithm::MlDsa44, "ssh-mldsa-44"),
    (Algorithm::MlDsa65, "ssh-mldsa-65"),
    (Algorithm::MlDsa87, "ssh-mldsa-87"),
];

/// PKIX-SSH 20.1, `regress/unittests/sshkey/testdata/mldsa_{1,2}` and
/// their `.fp` files. Go's `ssh.TestMLDSAPKIXSSHPublicKey` uses the first key.
#[test]
fn pkix_ssh_fingerprints() {
    use hex_literal::hex;
    use ssh_key::{HashAlg, private::MlDsaKeypair};

    // The fingerprint covers the SSH algorithm name and both string lengths
    // as well as the raw public key derived from the PKCS#8 seed.
    for (seed, expected) in [
        (
            hex!("f6308b132a453f09aa6db9c8af14a8700f18a22f26cc9926fe2c11046a647a7f"),
            "SHA256:c3jQNlq1/hwElvQy4QnJom72rW3rRoUSU97F0d2tvyw",
        ),
        (
            hex!("e3f2d8e3219651443a7b27f3df653819e492a689f220cd74c1f583c68cb7c250"),
            "SHA256:E9AXhT4YYApkQLRgPAQJD+fD4RTszba7aGnTwsKzlkY",
        ),
    ] {
        let pair = MlDsaKeypair::from_seed(Algorithm::MlDsa65, &seed).unwrap();
        let key = PrivateKey::from(pair);
        assert_eq!(key.fingerprint(HashAlg::Sha256).to_string(), expected);
    }
}

#[test]
fn openssh_key_files() {
    let mut rng = ChaCha8Rng::from_seed([3; 32]);
    let mut buf = [0; 8192];
    for (algorithm, name) in ALGORITHMS {
        let key = PrivateKey::random(&mut rng, algorithm.clone()).unwrap();
        let text = key.public_key().encode_openssh(&mut buf).unwrap();
        assert_eq!(text.split_once(' ').unwrap().0, name);
        let public = PublicKey::from_openssh(text).unwrap();
        assert_eq!(public.algorithm(), algorithm);
        assert_eq!(&public, key.public_key());

        let pem = key.encode_openssh(LineEnding::LF, &mut buf).unwrap();
        assert_eq!(PrivateKey::from_openssh(pem).unwrap(), key);
    }
}

#[cfg(feature = "encryption")]
#[test]
fn encrypted_openssh_key() {
    let mut rng = ChaCha8Rng::from_seed([9; 32]);
    let key = PrivateKey::random(&mut rng, Algorithm::MlDsa87).unwrap();
    let wrapped = key.encrypt(&mut rng, b"test password").unwrap();
    let pem = wrapped.to_openssh(LineEnding::LF).unwrap();
    let decoded = PrivateKey::from_openssh(pem.as_bytes()).unwrap();
    assert_eq!(decoded.decrypt(b"test password").unwrap(), key);
}

#[cfg(feature = "alloc")]
#[test]
fn seed_based_private_record() {
    use ssh_key::{encoding::Encode, private::MlDsaKeypair};

    // Section 5 of draft-sfluhrer-ssh-mldsa-08 leaves storage to implementations.
    // AsyncSSH appends the seed as an SSH string to the public key record.
    let seed = [42; 32];
    for (algorithm, _) in ALGORITHMS {
        let pair = MlDsaKeypair::from_seed(algorithm, &seed).unwrap();
        let key = PrivateKey::from(pair);
        let mut expected = key.public_key().to_bytes().unwrap();
        expected.extend_from_slice(&32u32.to_be_bytes());
        expected.extend_from_slice(&seed);
        assert_eq!(key.key_data().encode_vec().unwrap(), expected);
    }
}

#[cfg(feature = "alloc")]
#[test]
fn sshsig_round_trip() {
    use ssh_key::{HashAlg, SshSig};

    let mut rng = ChaCha8Rng::from_seed([4; 32]);
    let msg = b"signed by a standalone ML-DSA key";
    for (algorithm, _) in ALGORITHMS {
        let key = PrivateKey::random(&mut rng, algorithm.clone()).unwrap();
        let sig = key.sign("test", HashAlg::Sha512, msg).unwrap();
        let pem = sig.to_pem(LineEnding::LF).unwrap();
        let sig = SshSig::from_pem(pem).unwrap();
        assert_eq!(sig.algorithm(), algorithm);
        key.public_key().verify("test", msg, &sig).unwrap();
        assert!(key.public_key().verify("other", msg, &sig).is_err());
    }
}

#[cfg(feature = "alloc")]
#[test]
fn certificates_with_distinct_subject_and_ca_algorithms() {
    use hex_literal::hex;
    use sha2::{Digest, Sha256};
    use ssh_key::{Certificate, HashAlg, certificate::Builder, private::MlDsaKeypair};

    // SHA-256 of Certificate.Marshal() from golang.org/x/crypto/ssh v0.62.0.
    // SignCert reads a 32-byte zero nonce. Its crypto.Signer delegates to
    // Go 1.27.5's mldsa.PrivateKey.SignDeterministic with an empty context.
    // Each seed is the indicated byte repeated 32 times.
    let vectors = [
        (
            0x44,
            hex!("659b0fce3a0b520f8c34b09f8b07d19a3474f497930e9ff02e457267b9c1c401"),
        ),
        (
            0x65,
            hex!("f137446ce95cc9c2c64565bf4a259f25b38e48a246c6481b7acb03bcdc8a912b"),
        ),
        (
            0x87,
            hex!("091619fa2566c72d3f9e90b74e67d4b2f4611841e55e1d44ff06fd181d3d158e"),
        ),
    ];

    // Rotate the issuer so each parameter set appears once in each role.
    let mut ca =
        PrivateKey::from(MlDsaKeypair::from_seed(Algorithm::MlDsa87, &[0x87; 32]).unwrap());
    for ((algorithm, name), (seed, expected)) in ALGORITHMS.into_iter().zip(vectors) {
        let subject =
            PrivateKey::from(MlDsaKeypair::from_seed(algorithm.clone(), &[seed; 32]).unwrap());
        let mut builder = Builder::new([0; 32], subject.public_key(), 10, 20).unwrap();
        builder.valid_principal("user").unwrap();
        let issuer = ca.key_data().mldsa().unwrap();
        let cert = builder.sign(issuer).unwrap();
        assert_eq!(
            Sha256::digest(cert.to_bytes().unwrap()).as_slice(),
            expected
        );

        // Go's x/crypto/ssh defines these vendor-specific certificate names.
        let text = cert.to_openssh().unwrap();
        assert!(text.starts_with(&format!("{name}-cert-v01@golang.org ")));
        let cert = Certificate::from_openssh(&text).unwrap();
        assert_eq!(cert.algorithm(), algorithm);
        assert_eq!(cert.public_key(), subject.public_key().key_data());
        assert_eq!(cert.signature().algorithm(), ca.algorithm());
        cert.validate_at(15, &[ca.fingerprint(HashAlg::Sha256)])
            .unwrap();
        ca = subject;
    }
}

/// SHA-256 of the raw public key and deterministic signature generated with
/// OpenSSL 3.5.10. For each RFC 9881 seed-only key, the seed is the indicated
/// byte repeated 32 times. Sign the exact message (no newline) using
/// `openssl pkeyutl -sign -rawin -pkeyopt deterministic:1` with no context.
/// Keeping only digests avoids large binary fixtures and a runtime dependency.
#[test]
fn openssl_signatures() {
    use hex_literal::hex;
    use sha2::{Digest, Sha256};
    use signature::{RandomizedSigner, Signer, Verifier};
    use ssh_key::{Signature, encoding::Encode, private::MlDsaKeypair};

    let msg = b"ssh-key ML-DSA interoperability";
    let cases = [
        (
            Algorithm::MlDsa44,
            0x44,
            1312,
            2420,
            hex!("a697433bb609d9b503f4c8ae6382c38931d326bf5c2f8f03a332d30fac39048c"),
            hex!("d1cd5ebe8785ebf0d19ed9425a81b21295fab5bd62c144b1017ef2dbc2c9bd4a"),
        ),
        (
            Algorithm::MlDsa65,
            0x65,
            1952,
            3309,
            hex!("bcd3cce238546e2ce3b70cabb1f2b5c1f2efa200096911b8a85eb0530be36691"),
            hex!("83d1f6a2a71be6f13e9416489131a209feb648fc6b801c19f055b171df43efbb"),
        ),
        (
            Algorithm::MlDsa87,
            0x87,
            2592,
            4627,
            hex!("ab07580d6e65ec1f0fb6fea22eb9b4f4eb58642cd7c7ae50a73590741071625a"),
            hex!("7afb128c0c9f4aff33479875a98f00eb6695af632ec4cf18eaaabe92fe219433"),
        ),
    ];

    let mut rng = ChaCha8Rng::from_seed([7; 32]);
    for (alg, seed, pk_len, sig_len, pk_hash, sig_hash) in cases {
        let pair = MlDsaKeypair::from_seed(alg.clone(), &[seed; 32]).unwrap();
        let pk = pair.public();
        assert_eq!(pk.as_bytes().len(), pk_len);
        assert_eq!(Sha256::digest(pk.as_bytes()).as_slice(), pk_hash);

        let sig = pair.try_sign(msg).unwrap();
        assert_eq!(sig.algorithm(), alg);
        assert_eq!(sig.as_bytes().len(), sig_len);
        assert_eq!(Sha256::digest(sig.as_bytes()).as_slice(), sig_hash);

        // Sections 4 and 7 encode the algorithm name and the raw bytes as
        // two SSH strings. Check this layout independently of the decoder.
        let mut wire = [0; 4700];
        sig.encode(&mut wire.as_mut_slice()).unwrap();
        let wire = &wire[..sig.encoded_len().unwrap()];
        assert_eq!(&wire[..4], &12u32.to_be_bytes());
        assert_eq!(&wire[4..16], alg.as_str().as_bytes());
        assert_eq!(
            &wire[16..20],
            &u32::try_from(sig_len).unwrap().to_be_bytes()
        );
        assert_eq!(&wire[20..], sig.as_bytes());

        let decoded = Signature::try_from(wire).unwrap();
        pk.verify(msg, &decoded).unwrap();
        assert!(pk.verify(b"different", &decoded).is_err());
        let randomized = pair.try_sign_with_rng(&mut rng, msg).unwrap();
        assert_ne!(randomized, sig);
        pk.verify(msg, &randomized).unwrap();
    }
}

#[test]
fn reject_inconsistent_keys_and_signatures() {
    use signature::Signer;
    use ssh_key::{
        Signature,
        encoding::{Decode, Decoder, Encode},
        private::MlDsaKeypair,
    };

    // The names have equal lengths, so replacing one preserves SSH framing.
    // A well-formed ML-DSA-44 value must never decode under an ML-DSA-65 tag.
    let pair = MlDsaKeypair::from_seed(Algorithm::MlDsa44, &[1; 32]).unwrap();
    let mut wire = [0; 3000];
    let public = PublicKey::from(pair.public().clone());
    let key = public.key_data();
    key.encode(&mut wire.as_mut_slice()).unwrap();
    wire[4..16].copy_from_slice(b"ssh-mldsa-65");
    assert!(PublicKey::from_bytes(&wire[..key.encoded_len().unwrap()]).is_err());

    let signature = pair.try_sign(b"message").unwrap();
    signature.encode(&mut wire.as_mut_slice()).unwrap();
    wire[4..16].copy_from_slice(b"ssh-mldsa-65");
    assert!(Signature::try_from(&wire[..signature.encoded_len().unwrap()]).is_err());

    // The seed must derive exactly the public key in the private record.
    pair.encode(&mut wire.as_mut_slice()).unwrap();
    let n = pair.encoded_len().unwrap();
    wire[n - 1] ^= 1;
    let mut decoder = Decoder::from_bytes(&wire[..n]).unwrap();
    assert_eq!(
        MlDsaKeypair::decode(&mut decoder),
        Err(ssh_key::Error::PublicKey)
    );
}
