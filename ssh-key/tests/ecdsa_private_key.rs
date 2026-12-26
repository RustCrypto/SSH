//! ECDSA scalar parsing and validation tests.

#![cfg(feature = "ecdsa")]
#![allow(clippy::unwrap_used, reason = "tests")]

use encoding::{Base64Writer, Decode, Decoder, Encode};
use hex_literal::hex;
use ssh_key::{
    PrivateKey,
    private::{EcdsaKeypair, EcdsaPrivateKey},
};

// Throwaway OpenSSH key from https://github.com/RustCrypto/SSH/issues/620.
const SHORT_P256_KEY: &str = include_str!("examples/id_ecdsa_p256_short");

#[test]
fn keypair_components() {
    use signature::Keypair;

    for (fixture, check_pair) in [
        (SHORT_P256_KEY, cfg!(feature = "p256")),
        (
            include_str!("examples/id_ecdsa_p384"),
            cfg!(feature = "p384"),
        ),
        (
            include_str!("examples/id_ecdsa_p521"),
            cfg!(feature = "p521"),
        ),
    ] {
        let key = PrivateKey::from_openssh(fixture).unwrap();
        let pair = key.key_data().ecdsa().unwrap();
        let public = *pair.public();
        let scalar = pair.private_key_bytes();
        assert_eq!(pair.verifying_key(), public);
        assert_eq!(EcdsaKeypair::new(public, scalar).unwrap(), *pair);
        assert!(EcdsaKeypair::new(public, &scalar[1..]).is_err());

        // Change the scalar without changing its length or the encoded point.
        let mut encoded = vec![0; pair.encoded_len().unwrap()];
        pair.encode(&mut encoded.as_mut_slice()).unwrap();
        *encoded.last_mut().unwrap() ^= 1;
        let decoded = EcdsaKeypair::decode(&mut Decoder::from_bytes(&encoded).unwrap());
        if check_pair {
            assert_eq!(decoded, Err(ssh_key::Error::PublicKey));
        } else {
            assert_eq!(decoded.unwrap().public(), &public);
        }
    }
}

#[cfg(feature = "p256")]
#[test]
fn compressed_public_key_round_trip() {
    use p256::elliptic_curve::sec1::ToSec1Point;
    use ssh_key::public::EcdsaPublicKey;

    let secret = p256::SecretKey::from_slice(&[42; 32]).unwrap();
    let point = secret.public_key().to_sec1_point(true);
    let pair = EcdsaKeypair::new(EcdsaPublicKey::NistP256(point), &secret.to_bytes()).unwrap();
    assert_eq!(pair.public_key_bytes(), point.as_bytes());
    let mut encoded = vec![0; pair.encoded_len().unwrap()];
    pair.encode(&mut encoded.as_mut_slice()).unwrap();
    assert_eq!(
        EcdsaKeypair::decode(&mut Decoder::from_bytes(&encoded).unwrap()).unwrap(),
        pair
    );
}

#[test]
fn decode_short_p256_openssh() {
    let key = PrivateKey::from_openssh(SHORT_P256_KEY).unwrap();
    let pair = key.key_data().ecdsa().unwrap();
    assert_eq!(pair.curve(), ssh_key::EcdsaCurve::NistP256);
    assert_eq!(
        pair.private_key_bytes(),
        &hex!("0069aaed302f8421543fffa7b5eecb6f17a2bf72ab2df53b548aeab9e42d9106")
    );

    #[cfg(feature = "alloc")]
    {
        let encoded = key.to_openssh(ssh_key::LineEnding::LF).unwrap();
        assert_eq!(PrivateKey::from_openssh(encoded.as_str()).unwrap(), key);
    }
}

#[cfg(feature = "alloc")]
#[test]
fn encode_short_p256_openssh() {
    // OpenSSH writes the 31-byte scalar as a minimal `mpint`; re-encoding must match byte for byte.
    let key = PrivateKey::from_openssh(SHORT_P256_KEY).unwrap();
    let encoded = key.to_openssh(ssh_key::LineEnding::LF).unwrap();
    assert_eq!(encoded.as_str(), SHORT_P256_KEY);
}

#[cfg(feature = "encryption")]
#[test]
fn encrypt_decrypt_short_p256() {
    let key = PrivateKey::from_openssh(SHORT_P256_KEY).unwrap();
    let openssh_encrypted =
        PrivateKey::from_openssh(include_str!("examples/id_ecdsa_p256_short.enc")).unwrap();
    assert_eq!(openssh_encrypted.decrypt(b"password").unwrap(), key);

    let encrypted = key.encrypt(&mut getrandom::SysRng, b"password").unwrap();
    let encoded = encrypted.to_openssh(ssh_key::LineEnding::LF).unwrap();
    let decoded = PrivateKey::from_openssh(encoded.as_str()).unwrap();
    assert_eq!(decoded.decrypt(b"password").unwrap(), key);
}

#[cfg(all(feature = "alloc", feature = "p256"))]
#[test]
fn sign_with_short_p256() {
    let key = PrivateKey::from_openssh(SHORT_P256_KEY).unwrap();
    let signature = key
        .sign("test", ssh_key::HashAlg::Sha256, b"message")
        .unwrap();
    key.public_key()
        .verify("test", b"message", &signature)
        .unwrap();
}

/// Decode a length-prefixed scalar without requiring `ssh-key`'s `alloc` feature.
fn decode_scalar<const SIZE: usize>(bytes: &[u8]) -> ssh_key::Result<EcdsaPrivateKey<SIZE>> {
    let mut encoded = u32::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
    encoded.extend_from_slice(bytes);
    EcdsaPrivateKey::decode(&mut Decoder::from_bytes(&encoded)?)
}

fn encode_positive(bytes: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::new();
    if bytes.first().is_some_and(|byte| *byte >= 0x80) {
        encoded.push(0);
    }
    encoded.extend_from_slice(bytes);
    encoded
}

fn check_scalar_encodings<const SIZE: usize>() {
    // Cover every accepted length, including the 24-byte floor and 31-byte P-256 keys.
    for len in 24..=SIZE {
        let mut bytes = vec![0x42; len];
        bytes[0] = 1;
        let private = decode_scalar::<SIZE>(&bytes).unwrap();
        assert_eq!(&private.as_slice()[SIZE - len..], bytes);
        assert!(
            private.as_slice()[..SIZE - len]
                .iter()
                .all(|byte| *byte == 0)
        );

        // Accepts the fixed-width encoding written by `ssh-key` 0.7.0 and earlier.
        let mut fixed_width = vec![0; SIZE - len];
        fixed_width.extend_from_slice(&bytes);
        assert_eq!(decode_scalar::<SIZE>(&fixed_width).unwrap(), private);

        // Round-trips through `Encode`.
        let mut encoded = [0u8; 96];
        let mut writer = Base64Writer::new(&mut encoded).unwrap();
        private.encode(&mut writer).unwrap();
        let encoded = writer.finish().unwrap();
        let mut reader = Decoder::from_base64(encoded).unwrap();
        assert_eq!(private.encoded_len().unwrap(), reader.remaining_len());
        let decoded = EcdsaPrivateKey::<SIZE>::decode(&mut reader).unwrap();
        assert_eq!(private, reader.finish(decoded).unwrap());

        // Encodes the scalar at its own length, without leading zero padding.
        let mut expected = [0u8; 96];
        let mut writer = Base64Writer::new(&mut expected).unwrap();
        bytes.as_slice().encode(&mut writer).unwrap();
        assert_eq!(encoded, writer.finish().unwrap());

        // A set high bit requires a leading sign byte, regardless of magnitude length.
        bytes[0] = 0x80;
        assert_eq!(
            decode_scalar::<SIZE>(&bytes),
            Err(ssh_key::Error::FormatEncoding)
        );
        let padded = decode_scalar::<SIZE>(&encode_positive(&bytes)).unwrap();
        assert_eq!(&padded.as_slice()[SIZE - len..], bytes);

        // Additional leading zeros are accepted within the wire-length bound.
        let mut redundant = vec![0; SIZE + 1 - len];
        redundant.extend_from_slice(&bytes);
        assert_eq!(decode_scalar::<SIZE>(&redundant).unwrap(), padded);
        redundant.insert(0, 0);
        assert_eq!(
            decode_scalar::<SIZE>(&redundant),
            Err(encoding::Error::Length.into())
        );
    }

    // Zero and magnitudes below 24 bytes are rejected, even with enough padding
    // to fill the whole scalar or an additional sign byte.
    for len in 0..24 {
        let bytes = vec![0x80; len];
        assert!(decode_scalar::<SIZE>(&encode_positive(&bytes)).is_err());
        let mut padded = vec![0; SIZE + 1 - len];
        padded.extend_from_slice(&bytes);
        assert_eq!(
            decode_scalar::<SIZE>(&padded),
            Err(encoding::Error::Length.into())
        );
    }

    assert_eq!(
        decode_scalar::<SIZE>(&vec![1; SIZE + 1]),
        Err(encoding::Error::Length.into())
    );
}

#[test]
fn p256_scalar_encodings() {
    check_scalar_encodings::<32>();
}

#[test]
fn p384_scalar_encodings() {
    check_scalar_encodings::<48>();
}

#[test]
fn p521_scalar_encodings() {
    check_scalar_encodings::<66>();
}
