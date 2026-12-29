//! OpenSSH certificate tests.

#![cfg(feature = "alloc")]
#![allow(clippy::unwrap_used, reason = "tests")]

use core::str::FromStr;
use encoding::{
    Decode, Decoder, Encode,
    base64::{Base64, Encoding},
};
use hex_literal::hex;
use ssh_key::{Algorithm, Certificate, certificate::Field, public::KeyData};

#[cfg(feature = "ecdsa")]
use ssh_key::EcdsaCurve;

#[cfg(feature = "rsa")]
use ssh_key::HashAlg;

/// DSA OpenSSH Certificate
const DSA_CERT_EXAMPLE: &str = include_str!("examples/id_dsa_1024-cert.pub");

/// ECDSA/P-256 OpenSSH Certificate
#[cfg(feature = "ecdsa")]
const ECDSA_P256_CERT_EXAMPLE: &str = include_str!("examples/id_ecdsa_p256-cert.pub");

/// Ed25519 OpenSSH Certificate
const ED25519_CERT_EXAMPLE: &str = include_str!("examples/id_ed25519-cert.pub");

/// Ed25519 OpenSSH Certificate with deliberately invalid signature
#[cfg(feature = "ed25519")]
const ED25519_CERT_BADSIG_EXAMPLE: &str = include_str!("examples/id_ed25519-cert-badsig.pub");

/// Ed25519 OpenSSH Certificate with P-256 certificate authority
#[cfg(feature = "p256")]
const ED25519_CERT_WITH_P256_CA_EXAMPLE: &str =
    include_str!("examples/id_ed25519-cert-with-p256-ca.pub");

/// Ed25519 OpenSSH Certificate with RSA certificate authority
#[cfg(feature = "rsa")]
const ED25519_CERT_WITH_RSA_CA_EXAMPLE: &str =
    include_str!("examples/id_ed25519-cert-with-rsa-ca.pub");

/// RSA (4096-bit) OpenSSH Certificate
const RSA_4096_CERT_EXAMPLE: &str = include_str!("examples/id_rsa_4096-cert.pub");

/// Security Key (FIDO/U2F) ECDSA/NIST P-256 OpenSSH Certificate
#[cfg(feature = "ecdsa")]
const SK_ECDSA_P256_CERT_EXAMPLE: &str = include_str!("examples/id_sk_ecdsa_p256-cert.pub");

/// Security Key (FIDO/U2F) ECDSA/NIST P-384 OpenSSH Certificate
#[cfg(feature = "ecdsa")]
const SK_ECDSA_P384_CERT_EXAMPLE: &str = include_str!("examples/id_sk_ecdsa_p384-cert.pub");

/// Security Key (FIDO/U2F) Ed25519 OpenSSH Certificate
const SK_ED25519_CERT_EXAMPLE: &str = include_str!("examples/id_sk_ed25519-cert.pub");

/// Example certificate authority fingerprint (matches `id_ed25519.pub` example)
#[cfg(feature = "ed25519")]
const CA_FINGERPRINT: &str = "SHA256:UCUiLr7Pjs9wFFJMDByLgc3NrtdU344OgUM45wZPcIQ";

/// Valid certificate timestamp.
#[cfg(feature = "ed25519")]
const VALID_TIMESTAMP: u64 = 1750000000;

/// Timestamp which is before the validity window.
#[cfg(feature = "ed25519")]
const PAST_TIMESTAMP: u64 = 1500000000;

/// Expired certificate timestamp.
#[cfg(feature = "ed25519")]
const EXPIRED_TIMESTAMP: u64 = 2500000000;

// All views borrow directly from their certificate.
const _: () = {
    use ssh_key::certificate::{Options, Principals};
    let _: fn(&Certificate) -> &ssh_key::Comment = Certificate::comment;
    let _: fn(&Certificate) -> Principals<'_> = Certificate::valid_principals;
    let _: fn(&Certificate) -> Options<'_> = Certificate::critical_options;
    let _: fn(&Certificate) -> Options<'_> = Certificate::extensions;
};

#[test]
fn valid_principals_limit() {
    let original = Certificate::from_openssh(ED25519_CERT_EXAMPLE)
        .unwrap()
        .to_bytes()
        .unwrap();
    let mut reader = Decoder::from_bytes(&original).unwrap();

    // Locate the principals field after the algorithm, nonce, Ed25519 public key,
    // serial, certificate type, and key ID.
    for _ in 0..3 {
        reader.drain_prefixed().unwrap();
    }
    u64::decode(&mut reader).unwrap();
    u32::decode(&mut reader).unwrap();
    reader.drain_prefixed().unwrap();
    let start = original.len() - reader.remaining_len();
    reader.drain_prefixed().unwrap();
    let end = original.len() - reader.remaining_len();

    for count in [0, 256, 257] {
        let mut encoded = original[..start].to_vec();
        vec![String::new(); count].encode(&mut encoded).unwrap();
        encoded.extend_from_slice(&original[end..]);

        let mut reader = Decoder::from_bytes(&encoded).unwrap();
        let result = Certificate::decode(&mut reader);

        if count <= 256 {
            let cert = result.unwrap();
            assert_eq!(cert.valid_principals().len(), count);
            assert!(cert.valid_principals().iter().all(str::is_empty));
            assert_eq!(cert.valid_principals().contains(""), count > 0);
            assert!(!cert.valid_principals().contains("alice"));
            reader.finish(()).unwrap();
        } else {
            assert_eq!(result, Err(Field::ValidPrincipals.invalid_error()));
            // Leave principal 257's length prefix unread, along with the rest
            // of the certificate. Empty principals still count toward the limit.
            assert_eq!(encoded.len() - reader.remaining_len(), start + 4 + 256 * 4);
        }
    }
}

#[cfg(feature = "ed25519")]
#[test]
fn preserve_original_tbs_encoding() {
    use signature::Signer;
    use ssh_key::{Error, HashAlg, PrivateKey};

    let original = Certificate::from_openssh(RSA_4096_CERT_EXAMPLE).unwrap();
    let encoded = original.to_bytes().unwrap();
    let tbs = &encoded[..encoded.len() - original.signature().encoded_len_prefixed().unwrap()];
    let ca_key = PrivateKey::from_openssh(include_str!("examples/id_ed25519")).unwrap();
    assert_eq!(ca_key.public_key().key_data(), original.signature_key());
    original.verify_signature().unwrap();

    let mut reader = Decoder::from_bytes(tbs).unwrap();
    reader.drain_prefixed().unwrap(); // certificate algorithm
    let algorithm_end = tbs.len() - reader.remaining_len();
    reader.drain_prefixed().unwrap(); // nonce
    let exponent_start = tbs.len() - reader.remaining_len();
    reader.drain_prefixed().unwrap();
    let exponent_end = tbs.len() - reader.remaining_len();

    // Mpint decoding removes this redundant leading zero from the RSA exponent.
    let mut padded_exponent = tbs[..exponent_start].to_vec();
    hex!("00 01 00 01")
        .as_slice()
        .encode(&mut padded_exponent)
        .unwrap();
    padded_exponent.extend_from_slice(&tbs[exponent_end..]);

    reader.drain_prefixed().unwrap(); // RSA modulus
    u64::decode(&mut reader).unwrap(); // serial
    u32::decode(&mut reader).unwrap(); // certificate type
    reader.drain_prefixed().unwrap(); // key ID
    reader.drain_prefixed().unwrap(); // principals
    u64::decode(&mut reader).unwrap(); // valid after
    u64::decode(&mut reader).unwrap(); // valid before
    reader.drain_prefixed().unwrap(); // critical options
    let extensions_start = tbs.len() - reader.remaining_len();
    let extensions_len = u32::decode(&mut reader).unwrap();
    reader.drain_prefixed().unwrap(); // first extension name
    let data_start = tbs.len() - reader.remaining_len();
    assert_eq!(u32::decode(&mut reader).unwrap(), 0);

    // Change only the first extension from a flag to an encoded empty string.
    let mut nested_empty_string = tbs[..data_start].to_vec();
    nested_empty_string.extend_from_slice(&hex!("00000004 00000000"));
    nested_empty_string.extend_from_slice(&tbs[data_start + 4..]);
    nested_empty_string[extensions_start..extensions_start + 4]
        .copy_from_slice(&(extensions_len + 4).to_be_bytes());

    let mut variants = vec![(padded_exponent, false), (nested_empty_string, true)];
    // These accepted identifiers must survive even though RsaPublicKey's algorithm has no hash.
    for hash in [HashAlg::Sha256, HashAlg::Sha512] {
        let mut bytes = Algorithm::Rsa { hash: Some(hash) }
            .to_certificate_type()
            .encode_vec()
            .unwrap();
        bytes.extend_from_slice(&tbs[algorithm_end..]);
        variants.push((bytes, false));
    }

    for (tbs, changed_extension) in variants {
        let mut encoded = tbs.clone();
        original.signature().encode_prefixed(&mut encoded).unwrap();
        let changed = Certificate::from_bytes(&encoded).unwrap();
        assert_eq!(changed.public_key(), original.public_key());
        // The padding and algorithm variants leave the extension bytes intact.
        if changed_extension {
            let (_, data) = changed.extensions().iter().next().unwrap();
            assert!(!data.is_flag());
            assert_eq!(data.decode_string().unwrap(), "");
            assert_ne!(changed.extensions(), original.extensions());
        } else {
            assert_eq!(changed.extensions(), original.extensions());
        }
        assert_eq!(
            changed.verify_signature(),
            Err(Error::CertificateValidation)
        );

        // Sign the actual noncanonical bytes. Verification must use those bytes, too.
        encoded.truncate(tbs.len());
        ca_key
            .try_sign(&tbs)
            .unwrap()
            .encode_prefixed(&mut encoded)
            .unwrap();
        let mut cert = Certificate::from_bytes(&encoded).unwrap();
        cert.verify_signature().unwrap();
        assert_eq!(cert.encoded_len().unwrap(), encoded.len());
        assert_eq!(cert.to_bytes().unwrap(), encoded);

        // An unframed certificate can be followed by another field in the same decoder.
        let mut unframed = encoded.clone();
        42u32.encode(&mut unframed).unwrap();
        let mut reader = Decoder::from_bytes(&unframed).unwrap();
        assert_eq!(Certificate::decode(&mut reader).unwrap(), cert);
        assert_eq!(u32::decode(&mut reader).unwrap(), 42);
        reader.finish(()).unwrap();

        let mut reader = Decoder::from_bytes(&unframed).unwrap();
        let cert_type = String::decode(&mut reader).unwrap();
        let algorithm = Algorithm::new_certificate(&cert_type).unwrap();
        let decoded = Certificate::decode_as(algorithm, &mut reader).unwrap();
        assert_eq!(decoded.to_bytes().unwrap(), encoded);
        decoded.verify_signature().unwrap();
        assert_eq!(u32::decode(&mut reader).unwrap(), 42);
        reader.finish(()).unwrap();

        let openssh = format!(
            "{cert_type} {} new comment",
            Base64::encode_string(&encoded)
        );
        cert.set_comment("new comment");
        cert.verify_signature().unwrap();
        assert_eq!(cert.to_openssh().unwrap(), openssh);
        let reparsed = Certificate::from_openssh(&openssh).unwrap();
        assert_eq!(reparsed, cert);
        reparsed.verify_signature().unwrap();

        // Exercise the already-consumed-algorithm entry point used by KeyData, inside a larger
        // message. Neither the signature nor a following field may become part of the TBS.
        let mut message = encoded.encode_vec().unwrap();
        42u32.encode(&mut message).unwrap();
        let mut reader = Decoder::from_bytes(&message).unwrap();
        let key = reader.read_prefixed(KeyData::decode).unwrap();
        assert_eq!(key.encode_vec().unwrap(), encoded);
        key.certificate().unwrap().verify_signature().unwrap();
        assert_eq!(u32::decode(&mut reader).unwrap(), 42);
        reader.finish(()).unwrap();
    }
}

#[test]
fn decode_dsa_openssh() {
    let cert = Certificate::from_str(DSA_CERT_EXAMPLE).unwrap();
    assert_eq!(Algorithm::Dsa, cert.public_key().algorithm());

    let dsa_key = cert.public_key().dsa().unwrap();
    assert_eq!(
        &hex!(
            "dc3d89250ed9462114cb2c8d4816e3a511aaff1b06b0e01de17c1cb04e581bcab97176471d89fd7ca1817
             e3c48e2ccbafd2170f69e8e5c8b6ab69b9c5f45d95e1d9293e965227eee5b879b1123371c21b1db60f14b5e
             5c05a4782ceb43a32f449647703063621e7a286bec95b16726c18b5e52383d00b297a6b03489b06068a5"
        ),
        dsa_key.p().as_bytes(),
    );
    assert_eq!(
        &hex!("891815378597fe42d3fd261fe76df365845bbb87"),
        dsa_key.q().as_bytes(),
    );
    assert_eq!(
        &hex!(
            "4739b3908a8415466dc7b156fb98ecb71552a170ba0b3b7aa81bd81391de0a7ae7a1b45002dfeadc9225fbc
             520a713fe4104a74bed53fd5915da736365afd3f09777bbccfbadf7ac2b087b7f4d95fabe47d72a46e95088
             f9cd2a9fbf236b58a6982647f3c00430ad7352d47a25ebbe9477f0c3127da86ad7448644b76de5875c"
        ),
        dsa_key.g().as_bytes(),
    );
    assert_eq!(
        &hex!(
            "6042a6b3fd861344cb21ccccd8719e25aa0be0980e79cbabf4877f5ef071f6039770352eac3d4c368f29daf
             a57b475c78d44989f16577527e598334be6aae4abd750c36af80489d392697c1f32f3cf3c9a8b99bcddb53d
             7a37e1a28fd53d4934131cf41c437c6734d1e04004adcd925b84b3956c30c3a3904eecb31400b0df48"
        ),
        dsa_key.y().as_bytes(),
    );

    assert_eq!(b"user@example.com", cert.comment().as_bytes());
}

#[cfg(feature = "ecdsa")]
#[test]
fn decode_ecdsa_p256_openssh() {
    let cert = Certificate::from_str(ECDSA_P256_CERT_EXAMPLE).unwrap();
    assert_eq!(
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256
        },
        cert.public_key().algorithm(),
    );

    let ecdsa_key = cert.public_key().ecdsa().unwrap();
    assert_eq!(EcdsaCurve::NistP256, ecdsa_key.curve());
    assert_eq!(
        &hex!(
            "047c1fd8730ce53457be8d924098ec3648830f92aa8a2363ac656fdd4521fa6313e511f1891b4e9e5aaf8e1
             42d06ad15a66a4257f3f051d84e8a0e2f91ba807047"
        ),
        ecdsa_key.as_ref(),
    );

    assert_eq!(b"user@example.com", cert.comment().as_bytes());
}

#[test]
fn decode_ed25519_openssh() {
    let cert = Certificate::from_str(ED25519_CERT_EXAMPLE).unwrap();

    assert_eq!(Algorithm::Ed25519, cert.public_key().algorithm());
    assert_eq!(
        &hex!("b33eaef37ea2df7caa010defdea34e241f65f1b529a4f43ed14327f5c54aab62"),
        cert.public_key().ed25519().unwrap().as_ref(),
    );

    assert_eq!(b"user@example.com", cert.comment().as_bytes());
    assert_eq!(cert.valid_principals().len(), 1);
    assert_eq!(cert.valid_principals().get(0), Some("host.example.com"));
}

#[test]
fn decode_ed25519_openssh_with_crit_options() {
    let src = "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIBW/4zLqXWROWmN1sPgdySnH1GUsEFBjFrRwKKw71BoBAAAAIH1MFwI1oRdEifXgBQvWQfCBBtA/Pi8YCUE/I3wXFJo2AAAAAAAAAAAAAAABAAAAA2ZvbwAAAAAAAAAAAAAAAH//////////AAAAIwAAABFoZWxsb0BleGFtcGxlLmNvbQAAAAoAAAAGZm9vYmFyAAAAAAAAAAAAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIH1MFwI1oRdEifXgBQvWQfCBBtA/Pi8YCUE/I3wXFJo2AAAAUwAAAAtzc2gtZWQyNTUxOQAAAEDRoPdI48KyoaLgaDZsSGs80qBeYQOXBd84CX8GYzFt/L21rxF1EeuPOkgsx7Q39WllXp+FgMMojsHftK/DJHEN";
    let cert = Certificate::from_str(src).unwrap();

    assert_eq!(Algorithm::Ed25519, cert.public_key().algorithm());

    assert_eq!(cert.critical_options().iter().count(), 1);
    assert_eq!(
        cert.critical_options()
            .get("hello@example.com")
            .unwrap()
            .decode_string()
            .unwrap(),
        "foobar"
    );

    let openssh = cert.to_openssh().unwrap();

    assert_eq!(openssh, src);

    assert_eq!(cert, Certificate::from_str(&openssh).unwrap());
}

#[test]
fn decode_rsa_4096_openssh() {
    let cert = Certificate::from_str(RSA_4096_CERT_EXAMPLE).unwrap();
    assert_eq!(Algorithm::Rsa { hash: None }, cert.public_key().algorithm());

    let rsa_key = cert.public_key().rsa().unwrap();
    assert_eq!(4096, rsa_key.key_size());
    assert_eq!(&hex!("010001"), rsa_key.e().as_bytes());
    assert_eq!(
        &hex!(
            "b45911edc6ec5e7d2261a48c46ab889b1858306271123e6f02dc914cf3c0352492e8a6b7a7925added527
             e547dcebff6d0c19c0bc9153975199f47f4964ed20f5aceed4e82556b228a0c1fbfaa85e6339ba2ff4094d9
             4e2b09d43a3dd68225d0bbc858293cbf167b18d6374ebe79220a633d400176f1f6b46fd626acb252bf294aa
             db2acd59626a023a8e5ec53ced8685164c72ca3a2ec646812c6e61ffcba740ff15c054f0691e3a8d52c79c4
             4b7c1fc6c9704aed09ee0195bf09c5c5ba1173b7b1179be33fb3711d3b82e98f80521367a84303cb1236ebe
             8fc095683420a4de652c071d592759d42a0c9d2e73313cdfb71a071c936659433481a406308820e173b934f
             be877d873fec24d31a4d3bb9a3645055ca37bf710e214e5fc250d5964c66f18e4f05a3b93f42aa0753bd044
             e45b456c0e62fdcc1fcadef72930dc8a7a96b3e27d8eecea139a00aaf2fe79063ccb78d26d537625bdf0c4c
             8a68a04ed6f965eef7a6b1da5d8e26fc57f1047b97e2c594a9e420410977f22d1751b6d9498e8e457034049
             3c336bf86563ef03a15bc49b0ba6fe73201f64f0413ddb4d0cc5f6cf43389907e1df29e0cc388040e3371d0
             4814140f75cac08079431043222fb91f075d76be55cbe138e3b99a605c561c49dea50e253c8306c4f4f77d9
             96f898db64c5d8a0a15c6efa28b0934bf0b6f2b01950d877230fe4401078420fd6dd3"
        ),
        rsa_key.n().as_bytes(),
    );

    assert_eq!(b"user@example.com", cert.comment().as_bytes());
}

#[cfg(feature = "ecdsa")]
#[test]
fn decode_sk_ecdsa_p256_openssh() {
    let cert = Certificate::from_str(SK_ECDSA_P256_CERT_EXAMPLE).unwrap();
    assert_eq!(
        Algorithm::SkEcdsaSha2NistP256,
        cert.public_key().algorithm()
    );

    let ecdsa_key = cert.public_key().sk_ecdsa_p256().unwrap();
    assert_eq!(
        &hex!(
            "04810b409d8382f697d72425285a247d6336b2eb9a085236aa9d1e268747ca0e8ee227f17375e944a775392
             f1d35842d13f6237574ab03e00e9cc1799ecd8d931e"
        ),
        ecdsa_key.ec_point().as_ref(),
    );

    assert_eq!("ssh:", ecdsa_key.application());
    assert_eq!(b"user@example.com", cert.comment().as_bytes());
}

#[cfg(feature = "ecdsa")]
#[test]
fn decode_sk_ecdsa_p384_openssh() {
    let cert = Certificate::from_str(SK_ECDSA_P384_CERT_EXAMPLE).unwrap();
    assert_eq!(
        Algorithm::SkEcdsaSha2NistP384,
        cert.public_key().algorithm()
    );

    let ecdsa_key = cert.public_key().sk_ecdsa_p384().unwrap();
    assert_eq!(
        &hex!(
            "04fd2aff73b5f15461b6b4ae6de031095cdc7655aa7fe15b9dd809dc4dd2cceb2bedc9e0a3ccd21182462e4
             a9bded779d1b0143fc4e6e091ab35f84af1f9d8be0c824931bd318d39c584217c4295d58ac0aec5ebaaf9a8
             ea0cffaf21ae8d95e656"
        ),
        ecdsa_key.ec_point().as_ref(),
    );

    assert_eq!("ssh:p384-test", ecdsa_key.application());
    assert_eq!(b"user@example.com", cert.comment().as_bytes());
}

#[test]
fn decode_sk_ed25519_openssh() {
    let cert = Certificate::from_str(SK_ED25519_CERT_EXAMPLE).unwrap();

    assert_eq!(Algorithm::SkEd25519, cert.public_key().algorithm());

    let ed25519_key = cert.public_key().sk_ed25519().unwrap();
    assert_eq!(
        &hex!("2168fe4e4b53cf3adeeeba602f5e50edb5ef441dba884f5119109db2dafdd733"),
        ed25519_key.public_key().as_ref(),
    );

    assert_eq!("ssh:", ed25519_key.application());
    assert_eq!(b"user@example.com", cert.comment().as_bytes());
}

#[test]
fn encode_dsa_openssh() {
    let cert = Certificate::from_str(DSA_CERT_EXAMPLE).unwrap();
    assert_eq!(DSA_CERT_EXAMPLE.trim_end(), &cert.to_openssh().unwrap());
}

#[cfg(feature = "ecdsa")]
#[test]
fn encode_ecdsa_p256_openssh() {
    let cert = Certificate::from_str(ECDSA_P256_CERT_EXAMPLE).unwrap();
    assert_eq!(
        ECDSA_P256_CERT_EXAMPLE.trim_end(),
        &cert.to_openssh().unwrap()
    );
}

#[test]
fn encode_ed25519_openssh() {
    let cert = Certificate::from_str(ED25519_CERT_EXAMPLE).unwrap();
    assert_eq!(ED25519_CERT_EXAMPLE.trim_end(), &cert.to_openssh().unwrap());
}

#[test]
fn non_utf8_comment() {
    const COMMENT: &[u8] = b"user@example.com\xffsuffix";
    let mut cert = Certificate::from_openssh(ED25519_CERT_EXAMPLE).unwrap();
    let bytes = cert.to_bytes().unwrap();
    cert.set_comment(COMMENT);

    assert_eq!(cert.comment().as_bytes(), COMMENT);
    assert!(cert.comment().as_str().is_err());
    assert_eq!(cert.to_openssh().unwrap(), ED25519_CERT_EXAMPLE.trim_end());
    assert_eq!(cert.to_bytes().unwrap(), bytes);
    let decoded = Certificate::from_bytes(&bytes).unwrap();
    assert!(decoded.comment().is_empty());
}

#[test]
fn encode_rsa_4096_openssh() {
    let cert = Certificate::from_str(RSA_4096_CERT_EXAMPLE).unwrap();
    assert_eq!(
        RSA_4096_CERT_EXAMPLE.trim_end(),
        &cert.to_openssh().unwrap()
    );
}

fn decode_keydata(certificate_str: &str) {
    // Decode certificate from OpenSSH format to bytes-on-wire
    let cert = Certificate::from_str(certificate_str).unwrap();
    let cert_encoded = cert.to_bytes().unwrap();

    // Decode bytes-on-wire to KeyData
    let mut reader = Decoder::from_bytes(&cert_encoded).unwrap();
    let key_data = KeyData::decode(&mut reader).unwrap();

    // Callers can also read the identifier before dispatching to either decoder.
    let mut reader = Decoder::from_bytes(&cert_encoded).unwrap();
    let name = String::decode(&mut reader).unwrap();
    let algorithm = Algorithm::new_certificate(&name).unwrap();
    let mut body = reader.clone();
    let decoded = Certificate::decode_as(algorithm.clone(), &mut body).unwrap();
    assert_eq!(
        body.finish(decoded).unwrap(),
        *key_data.certificate().unwrap()
    );
    let decoded = KeyData::decode_as_certificate(algorithm, &mut reader).unwrap();
    assert_eq!(reader.finish(decoded).unwrap(), key_data);

    // Convert KeyData to Certificate and override comment from
    // OpenSSH encapsulation format so input and output match
    let mut cert_decoded = key_data.into_certificate().unwrap();
    cert_decoded.set_comment(cert.comment().clone());

    // Write Certificate to OpenSSH format and compare to input
    assert_eq!(
        certificate_str.trim_end(),
        &cert_decoded.to_openssh().unwrap()
    );
}

#[cfg(feature = "ecdsa")]
#[test]
fn decode_ecdsa_keydata() {
    decode_keydata(ECDSA_P256_CERT_EXAMPLE);
}

#[cfg(feature = "ed25519")]
#[test]
fn decode_ed25519_keydata() {
    decode_keydata(ED25519_CERT_EXAMPLE);
}

#[test]
fn decode_rsa_4096_keydata() {
    decode_keydata(RSA_4096_CERT_EXAMPLE);
}

fn encode_keydata(certificate_str: &str) {
    // Decode the certificate's binary representation directly from the base64
    let cert_base64 = certificate_str.split_whitespace().nth(1).unwrap();
    let cert_bytes = Base64::decode_vec(cert_base64).unwrap();

    // Parse the certificate from the same OpenSSH public key string, then re-encode it as binary
    // using KeyData's Encode implementation
    let cert = Certificate::from_str(certificate_str).unwrap();
    let key_data = KeyData::from(cert);
    let key_encoded = key_data.encode_vec().unwrap();

    // Compare the decoded base64 to the parsed and re-encoded KeyData
    assert_eq!(cert_bytes, key_encoded);
}

#[cfg(feature = "ecdsa")]
#[test]
fn encode_ecdsa_keydata() {
    encode_keydata(ECDSA_P256_CERT_EXAMPLE);
}

#[cfg(feature = "ed25519")]
#[test]
fn encode_ed25519_keydata() {
    encode_keydata(ED25519_CERT_EXAMPLE);
}

#[test]
fn encode_rsa_4096_keydata() {
    encode_keydata(RSA_4096_CERT_EXAMPLE);
}

#[cfg(feature = "ed25519")]
#[test]
fn verify_ed25519_certificate_signature() {
    let cert = Certificate::from_str(ED25519_CERT_EXAMPLE).unwrap();
    assert_eq!(Algorithm::Ed25519, cert.signature_key().algorithm());
    assert!(cert.verify_signature().is_ok());
}

#[cfg(feature = "ed25519")]
#[test]
fn reject_ed25519_certificate_with_invalid_signature() {
    let cert = Certificate::from_str(ED25519_CERT_BADSIG_EXAMPLE).unwrap();
    assert!(cert.verify_signature().is_err());
}

#[cfg(feature = "ed25519")]
#[test]
fn validate_certificate() {
    let cert = Certificate::from_str(ED25519_CERT_EXAMPLE).unwrap();
    let ca = CA_FINGERPRINT.parse().unwrap();
    assert!(cert.validate_at(VALID_TIMESTAMP, &[ca]).is_ok());
}

#[cfg(all(feature = "ed25519", feature = "std"))]
#[test]
fn validate_certificate_against_system_clock() {
    let cert = Certificate::from_str(ED25519_CERT_EXAMPLE).unwrap();
    let ca = CA_FINGERPRINT.parse().unwrap();
    assert!(cert.validate(&[ca]).is_ok());
}

#[cfg(feature = "ed25519")]
#[test]
fn reject_certificate_with_invalid_signature() {
    let cert = Certificate::from_str(ED25519_CERT_BADSIG_EXAMPLE).unwrap();
    let ca = CA_FINGERPRINT.parse().unwrap();
    assert!(cert.validate_at(VALID_TIMESTAMP, &[ca]).is_err());
}

#[cfg(feature = "ed25519")]
#[test]
fn reject_certificate_with_untrusted_ca() {
    let cert = Certificate::from_str(ED25519_CERT_EXAMPLE).unwrap();
    let ca = Certificate::from_str(DSA_CERT_EXAMPLE)
        .unwrap()
        .public_key()
        .fingerprint(Default::default());

    assert!(cert.validate_at(VALID_TIMESTAMP, &[ca]).is_err());
}

#[cfg(feature = "ed25519")]
#[test]
fn reject_expired_certificate() {
    let cert = Certificate::from_str(ED25519_CERT_EXAMPLE).unwrap();
    let ca = CA_FINGERPRINT.parse().unwrap();
    assert!(cert.validate_at(EXPIRED_TIMESTAMP, &[ca]).is_err());
}

#[cfg(feature = "ed25519")]
#[test]
fn reject_certificate_with_future_valid_after() {
    let cert = Certificate::from_str(ED25519_CERT_EXAMPLE).unwrap();
    let ca = CA_FINGERPRINT.parse().unwrap();
    assert!(cert.validate_at(PAST_TIMESTAMP, &[ca]).is_err());
}

#[cfg(feature = "p256")]
#[test]
fn verify_p256_certificate_signature() {
    let cert = Certificate::from_str(ED25519_CERT_WITH_P256_CA_EXAMPLE).unwrap();
    assert_eq!(
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256
        },
        cert.signature_key().algorithm()
    );
    assert!(cert.verify_signature().is_ok());
}

#[cfg(feature = "rsa")]
#[test]
fn verify_rsa_certificate_signature() {
    let cert = Certificate::from_str(ED25519_CERT_WITH_RSA_CA_EXAMPLE).unwrap();
    assert_eq!(
        Algorithm::Rsa { hash: None },
        cert.signature_key().algorithm()
    );
    assert!(cert.verify_signature().is_ok());
    assert_eq!(
        Algorithm::Rsa {
            hash: Some(HashAlg::Sha512)
        },
        cert.signature().algorithm()
    );
}
