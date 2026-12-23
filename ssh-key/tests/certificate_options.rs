//! Lossless certificate options and extensions (RustCrypto/SSH#651).

#![cfg(feature = "alloc")]

use ssh_key::{
    Certificate, Result,
    certificate::{OptionData, Options},
    encoding::{Decode, Encode},
};

// OpenSSH 10.0p2, disposable CA, tests/examples/id_ed25519.pub as subject.
// ssh-keygen -s ca -I options -n alice -V 20200101Z:20300101Z -O clear \
//   -O permit-pty -O extension:empty@example.com= \
//   -O extension:text@example.com=example id_ed25519-options.pub
const CERT: &str = include_str!("examples/id_ed25519-options-cert.pub");

#[test]
fn openssh_flags_and_empty_strings() -> Result<()> {
    let cert = Certificate::from_openssh(CERT)?;
    let extensions = cert.extensions();
    assert!(cert.critical_options().is_empty());
    assert!(
        extensions
            .get("permit-pty")
            .is_some_and(OptionData::is_flag)
    );
    assert_eq!(&extensions["empty@example.com"], &[0; 4]);
    let empty = extensions.get("empty@example.com").expect("nested string");
    assert!(!empty.is_flag());
    assert_eq!(empty.decode_string()?, "");
    assert_eq!(
        extensions
            .get("text@example.com")
            .expect("text")
            .decode_string()?,
        "example"
    );
    assert_eq!(
        extensions
            .into_iter()
            .map(|(name, _)| name)
            .collect::<Vec<_>>(),
        ["empty@example.com", "permit-pty", "text@example.com"]
    );
    assert_eq!(extensions.get("absent"), None);
    assert_eq!(extensions.get("PERMIT-PTY"), None);
    assert_eq!(extensions.get("zz"), None);
    assert_eq!(cert.to_openssh()?, CERT.trim_end());
    #[cfg(feature = "ed25519")]
    cert.verify_signature()?;
    Ok(())
}

#[test]
fn borrow_and_decode_exact_payloads() -> Result<()> {
    #[derive(Debug, Decode, Encode, Eq, PartialEq)]
    #[ssh(crate = ssh_key::encoding)]
    struct Limit {
        seconds: u32,
        renewable: bool,
    }

    let binary = b"\0\0\0\x01a\0\0\0\x05\0\0\0\x3c\x01";
    let section = Options::from_bytes(binary)?;
    let value = section.get("a").expect("entry");
    let payload = &binary[9..];
    let indexed = &section["a"];
    assert!(core::ptr::eq(value.as_bytes(), payload));
    assert!(core::ptr::eq(indexed, payload));
    assert!(value.decode_string().is_err());
    assert!(value.decode_value::<u32>().is_err());
    let limit = Limit {
        seconds: 60,
        renewable: true,
    };
    assert_eq!(value.decode_value::<Limit>()?, limit);
    assert_eq!(limit.encode_vec()?, value.as_bytes());
    for invalid in [&b""[..], b"\0\0\0\x01", b"\0\0\0\x01\xff", b"\0\0\0\0x"] {
        assert!(OptionData::from_bytes(invalid).decode_string().is_err());
    }
    Ok(())
}

#[test]
fn validate_the_entire_section_before_lookup() -> Result<()> {
    assert!(Options::from_bytes(&[])?.is_empty());
    let flag = b"\0\0\0\x01a\0\0\0\0";
    for len in 1..flag.len() {
        assert!(Options::from_bytes(&flag[..len]).is_err());
    }
    for invalid in [
        &flag[..],              // repeated name
        b"\0\0\0\x01A\0\0\0\0", // out of order
        b"\0\0\0\x01\xff\0\0\0\0",
        b"\0\0\0\x01b\xff\xff\xff\xff",
        b"\0",
    ] {
        assert!(Options::from_bytes(&[flag.as_slice(), invalid].concat()).is_err());
    }
    Ok(())
}

#[test]
#[should_panic(expected = "no such certificate option")]
fn indexing_requires_a_present_name() {
    let section = Options::from_bytes(&[]).expect("empty section");
    let _ = &section["absent"];
}

#[test]
fn certificate_traits() {
    fn assert_traits<T: Clone + Send + Sync + Unpin>() {}
    assert_traits::<Certificate>();
    assert_traits::<ssh_key::PublicKey>();
}

// Substitute fields in the OpenSSH fixture for decode-only tests. Its first
// section is empty and the two sections are adjacent. These substitutions
// invalidate the signature. Signing and verification are covered separately.
fn with_sections(critical: &[u8], extensions: &[u8]) -> Result<Vec<u8>> {
    let cert = Certificate::from_openssh(CERT)?;
    let wire = cert.to_bytes()?;
    let section = cert.extensions().as_bytes();
    let start = wire
        .windows(section.len())
        .position(|w| w == section)
        .expect("extensions");
    let mut altered = wire[..start - 8].to_vec();
    critical.encode(&mut altered)?;
    extensions.encode(&mut altered)?;
    altered.extend_from_slice(&wire[start + section.len()..]);
    Ok(altered)
}

#[test]
fn binary_payloads_are_opaque_in_both_sections() -> Result<()> {
    for payload in [
        &b"\xff"[..],              // opaque
        b"\0\0\0\x01\xff",         // nested binary string
        b"\0\0\0\x01",             // opaque, despite the apparent length
        b"\0\0\0\x01x\0\0\0\x01y", // two nested strings
    ] {
        let mut section = "vendor@example.com".encode_vec()?;
        payload.encode(&mut section)?;
        let wire = with_sections(&section, &section)?;
        let cert = Certificate::from_bytes(&wire)?;
        for options in [cert.critical_options(), cert.extensions()] {
            assert!(!options.is_empty());
            assert_eq!(options.as_bytes(), section);
            assert_eq!(&options["vendor@example.com"], payload);
        }
        assert_eq!(cert.to_bytes()?, wire);
    }
    Ok(())
}

#[test]
fn binary_entries_still_require_valid_framing_and_name_order() -> Result<()> {
    let opaque = b"\0\0\0\x01b\0\0\0\x01\xff";
    for suffix in [
        &b"\0\0\0\x01b\0\0\0\0"[..], // duplicate
        b"\0\0\0\x01a\0\0\0\0",      // out of order
        b"\0\0\0\x01\xff\0\0\0\0",   // invalid name
        b"\0\0\0\x01c\0\0\0\x02x",   // truncated outer payload
    ] {
        let section = [opaque.as_slice(), suffix].concat();
        assert!(Certificate::from_bytes(&with_sections(&[], &section)?).is_err());
        assert!(Certificate::from_bytes(&with_sections(&section, &[])?).is_err());
    }
    Ok(())
}

#[cfg(feature = "ed25519")]
#[test]
fn signed_mixed_sections_round_trip() -> Result<()> {
    use ssh_key::{PrivateKey, certificate::Builder, encoding::Decoder, public::KeyData};

    let key = PrivateKey::from_openssh(include_str!("../tests/examples/id_ed25519"))?;
    let mut builder = Builder::new(b"nonce".as_slice(), key.public_key(), 0, 100)?;
    let opaque = [0xff, 0x80, 0];
    builder
        .valid_principal("alice")?
        .extension_data("permit-pty", [])?
        .extension_data("opaque@example.com", opaque)?
        .extension_data("empty@example.com", "".encode_vec()?)?
        .extension_data("text@example.com", "hello".encode_vec()?)?
        .critical_option_data("vendor@example.com", opaque)?
        .critical_option_data("force-command", "echo ok".encode_vec()?)?;
    assert!(builder.extension_data("opaque@example.com", []).is_err());
    assert!(builder.extension_data("permit-pty", []).is_err());
    assert!(builder.critical_option_data("force-command", []).is_err());

    let signed = builder.sign(&key)?;
    let wire = signed.to_bytes()?;
    let text = signed.to_openssh()?;
    let mut reader = Decoder::from_bytes(&wire)?;
    let data = KeyData::decode(&mut reader)?;
    reader.ensure_finished()?;
    let nested = data.certificate().expect("certificate");
    for cert in [
        &signed,
        &Certificate::from_bytes(&wire)?,
        &Certificate::from_openssh(&text)?,
        nested,
    ] {
        assert_eq!(cert, &signed);
        cert.verify_signature()?;
        let critical = cert.critical_options();
        assert_eq!(critical.iter().count(), 2);
        assert_eq!(critical["vendor@example.com"], opaque);
        assert_eq!(
            critical
                .get("force-command")
                .expect("command")
                .decode_string()?,
            "echo ok"
        );
        let extensions = cert.extensions();
        assert_eq!(
            extensions
                .get("text@example.com")
                .expect("text")
                .decode_string()?,
            "hello"
        );
        assert_eq!(extensions.iter().count(), 4);
        assert_eq!(extensions["opaque@example.com"], opaque);
        assert_eq!(extensions["empty@example.com"], [0; 4]);
        assert!(
            extensions
                .get("permit-pty")
                .is_some_and(OptionData::is_flag)
        );
        assert_eq!(cert.to_bytes()?, wire);
    }
    Ok(())
}

#[cfg(feature = "ed25519")]
#[test]
fn a_valid_signature_does_not_authorize_unknown_critical_options() -> Result<()> {
    use ssh_key::{HashAlg, PrivateKey, certificate::Builder};

    let key = PrivateKey::from_openssh(include_str!("examples/id_ed25519"))?;
    let ca = key.public_key().fingerprint(HashAlg::Sha256);

    // This application supports no critical options. The issuer, principal,
    // validity interval, and binary payload stay fixed across all three cases.
    for (critical, extension) in [(false, false), (false, true), (true, false)] {
        let mut builder = Builder::new(b"nonce".as_slice(), key.public_key(), 0, 100)?;
        builder.valid_principal("alice")?;
        if critical {
            builder.critical_option_data("limit@example.com", [0xff])?;
        }
        if extension {
            builder.extension_data("limit@example.com", [0xff])?;
        }
        let wire = builder.sign(&key)?.to_bytes()?;
        let cert = Certificate::from_bytes(&wire)?;
        cert.validate_at(42, &[ca])?;
        let authorized = cert.cert_type().is_user()
            && cert.valid_principals() == ["alice"]
            && cert.critical_options().is_empty();
        assert_eq!(authorized, !critical);
        assert_eq!(cert.extensions().is_empty(), !extension);
    }
    Ok(())
}
