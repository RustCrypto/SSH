//! Check human-readable and compact serde representations against OpenSSH fixtures.

#![cfg(all(feature = "alloc", feature = "serde"))]
#![allow(clippy::unwrap_used, reason = "tests")]

use core::{fmt::Debug, str::FromStr};
use encoding::{
    Decoder,
    base64::{Base64, Encoding},
};
use serde::{Serialize, de::DeserializeOwned};
use serde_test::{
    Compact, Configure, Token, assert_de_tokens, assert_de_tokens_error, assert_ser_tokens,
    assert_tokens,
};
use ssh_key::{Certificate, Error, PublicKey, SshSig};

const PUBLIC_KEY: &str = include_str!("examples/id_ed25519.pub");

fn byte_sequence(bytes: &[u8]) -> Vec<Token> {
    let mut tokens = vec![Token::Seq {
        len: Some(bytes.len()),
    }];
    tokens.extend(bytes.iter().copied().map(Token::U8));
    tokens.push(Token::SeqEnd);
    tokens
}

#[test]
fn public_keys_and_certificates() {
    check_key::<PublicKey>(PUBLIC_KEY.trim_end());
    check_key::<Certificate>(include_str!("examples/id_ed25519-cert.pub").trim_end());
    check_key::<Certificate>(include_str!("examples/id_ed25519-options-cert.pub").trim_end());
}

fn check_key<T>(line: &'static str)
where
    T: Debug + PartialEq + FromStr<Err = Error> + Serialize + DeserializeOwned,
{
    // The comment belongs to the text line. The wire form contains just the Base64 payload.
    let (algorithm, rest) = line.split_once(' ').unwrap();
    let payload = rest.split_ascii_whitespace().next().unwrap();
    let wire = byte_sequence(&Base64::decode_vec(payload).unwrap());
    let key = line.parse::<T>().unwrap();
    let bare = format!("{algorithm} {payload}").parse::<T>().unwrap();
    assert_ser_tokens(&(&key).compact(), &wire);
    assert_de_tokens(&bare.compact(), &wire);
    assert_tokens(&key.readable(), &[Token::Str(line)]);
}

#[test]
fn signatures() {
    for pem in [
        include_str!("examples/sshsig_ed25519"),
        include_str!("examples/sshsig_sk_ed25519"),
    ] {
        let signature = SshSig::from_pem(pem).unwrap();
        assert_tokens(&signature.clone().readable(), &[Token::Str(pem)]);
        let mut decoder = Decoder::from_pem(pem).unwrap();
        let mut wire = vec![0; decoder.remaining_len()];
        decoder.read(&mut wire).unwrap();
        assert_tokens(&signature.compact(), &byte_sequence(&wire));

        wire.push(0);
        assert_de_tokens_error::<Compact<SshSig>>(
            &byte_sequence(&wire),
            &encoding::Error::TrailingData { remaining: 1 }.to_string(),
        );
    }
}

#[cfg(feature = "sha2")]
#[test]
fn fingerprints() {
    use ssh_key::HashAlg;
    let key = PublicKey::from_openssh(PUBLIC_KEY).unwrap();
    // ssh-keygen -lf id_ed25519.pub -E sha256 / sha512
    for (hash, expected) in [
        (
            HashAlg::Sha256,
            "SHA256:UCUiLr7Pjs9wFFJMDByLgc3NrtdU344OgUM45wZPcIQ",
        ),
        (
            HashAlg::Sha512,
            "SHA512:8Hm4eNTiYk9l6WR85IqY+UK4AXajRf5auLD/QIxCZQLwGpDiEDiXZ0ZttPuhyG8IHsWbt2zu8G0+G6VIVXoHhA",
        ),
    ] {
        let fingerprint = key.fingerprint(hash);
        assert_tokens(&fingerprint.readable(), &[Token::Str(expected)]);
        assert_tokens(&fingerprint.compact(), &[Token::Str(expected)]);
    }
}
