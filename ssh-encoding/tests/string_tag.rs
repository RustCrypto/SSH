//! Wire format and framing of enums with SSH string tags.

#![cfg(feature = "derive")]

use ssh_encoding::{self as wire, Decode, Decoder, Encode, Error, Result};

fn round_trip<T: Encode + Decode<Error = Error> + PartialEq + core::fmt::Debug>(
    value: T,
    bytes: &[u8],
) -> Result<()> {
    let mut buf = [0u8; 128];
    assert_eq!(value.encoded_len()?, bytes.len());
    let mut writer = &mut buf[..bytes.len()];
    value.encode(&mut writer)?;
    assert!(writer.is_empty());
    assert_eq!(&buf[..bytes.len()], bytes);

    let mut reader = Decoder::from_bytes(bytes)?;
    let decoded = T::decode(&mut reader)?;
    assert_eq!(reader.finish(decoded)?, value);
    Ok(())
}

#[test]
fn openssh_global_request() -> Result<()> {
    // OpenSSH PROTOCOL section 2.2, following SSH_MSG_GLOBAL_REQUEST.
    #[derive(Debug, PartialEq, Encode, Decode)]
    #[ssh(tag = "string", private_use)]
    enum GlobalRequest {
        #[ssh(tag = "no-more-sessions@openssh.com")]
        NoMoreSessions { want_reply: bool },
    }

    round_trip(
        GlobalRequest::NoMoreSessions { want_reply: false },
        b"\0\0\0\x1cno-more-sessions@openssh.com\0",
    )?;

    let mut reader = Decoder::from_bytes(b"\0\0\0\x1cNo-more-sessions@openssh.com\0")?;
    assert!(matches!(
        GlobalRequest::decode(&mut reader),
        Err(Error::Label(_))
    ));
    assert_eq!(reader.remaining_len(), 1);
    Ok(())
}

#[test]
fn all_variant_shapes() -> Result<()> {
    #[derive(Debug, PartialEq, Encode, Decode)]
    #[ssh(tag = "string", crate = wire)]
    enum Message<T: Encode + Decode<Error = Error>> {
        #[ssh(tag = "x")]
        Empty,
        #[ssh(tag = "X")]
        Pair(T, u8),
        #[ssh(tag = "data")]
        Data {
            writer: u8,
            #[ssh(length_prefixed)]
            tag: T,
        },
    }

    round_trip(Message::<u8>::Empty, b"\0\0\0\x01x")?;
    round_trip(Message::Pair(42u8, 7), b"\0\0\0\x01X\x2a\x07")?;
    round_trip(
        Message::Data {
            writer: 1,
            tag: 2u8,
        },
        b"\0\0\0\x04data\x01\0\0\0\x01\x02",
    )?;
    let mut reader = Decoder::from_bytes(b"\0\0\0\x01\xff")?;
    assert_eq!(
        Message::<u8>::decode(&mut reader),
        Err(Error::CharacterEncoding)
    );
    Ok(())
}

#[test]
fn body_and_container_lengths() -> Result<()> {
    #[derive(Debug, PartialEq, Encode, Decode)]
    #[ssh(tag = "string", body = "length_prefixed", length_prefixed)]
    enum Message {
        #[ssh(tag = "a")]
        Empty,
        #[ssh(tag = "b")]
        Pair(u8, #[ssh(length_prefixed)] u8),
        #[ssh(tag = "c")]
        Data { writer: u32 },
    }

    round_trip(Message::Empty, b"\0\0\0\x09\0\0\0\x01a\0\0\0\0")?;
    round_trip(
        Message::Pair(1, 2),
        b"\0\0\0\x0f\0\0\0\x01b\0\0\0\x06\x01\0\0\0\x01\x02",
    )?;
    round_trip(
        Message::Data { writer: 42 },
        b"\0\0\0\x0d\0\0\0\x01c\0\0\0\x04\0\0\0\x2a",
    )
}

#[test]
fn skip_only_unknown_bodies() -> Result<()> {
    #[derive(Debug, PartialEq)]
    struct MessageError(Error);

    impl From<Error> for MessageError {
        fn from(error: Error) -> Self {
            Self(error)
        }
    }

    #[derive(Debug, PartialEq, Decode)]
    #[ssh(tag = "string", body = "length_prefixed", error = MessageError)]
    enum Message {
        #[ssh(other)]
        Other,
        #[ssh(tag = "a")]
        Data(u8),
    }

    let bytes = b"\0\0\0\x01b\0\0\0\x02\xff\0\0\0\0\x01a\0\0\0\x01\x2a";
    let mut reader = Decoder::from_bytes(bytes)?;
    assert_eq!(Message::decode(&mut reader), Ok(Message::Other));
    assert_eq!(Message::decode(&mut reader), Ok(Message::Data(42)));
    reader.ensure_finished()?;

    let mut long = [0u8; 4 + 65 + 4];
    long[3] = 65;
    long[4..69].fill(b'x');
    let mut reader = Decoder::from_bytes(&long)?;
    assert_eq!(Message::decode(&mut reader), Ok(Message::Other));
    reader.ensure_finished()?;

    let decode = |bytes: &[u8]| Message::decode(&mut Decoder::from_bytes(bytes).unwrap());
    assert_eq!(decode(&bytes[..10]), Err(MessageError(Error::Length)));
    assert_eq!(
        decode(b"\0\0\0\x01a\0\0\0\0\x2a"),
        Err(MessageError(Error::Length)),
    );
    assert_eq!(
        decode(b"\0\0\0\x01a\0\0\0\x02\x01\x02"),
        Err(MessageError(Error::TrailingData { remaining: 1 })),
    );
    Ok(())
}

#[cfg(feature = "alloc")]
#[test]
fn preserve_opaque_bodies() -> Result<()> {
    // Vendor entries in SSH_MSG_EXT_INFO. OpenSSH PROTOCOL section 1.8
    // advertises ping support with an ASCII version inside the value string.
    #[derive(Debug, PartialEq, Encode, Decode)]
    #[ssh(tag = "string", private_use, body = "length_prefixed")]
    enum VendorExtension {
        #[ssh(tag = "ping@openssh.com")]
        Ping(u8),
        #[ssh(other)]
        Other(String, Vec<u8>),
    }

    round_trip(
        VendorExtension::Ping(b'0'),
        b"\0\0\0\x10ping@openssh.com\0\0\0\x01\x30",
    )?;
    round_trip(
        VendorExtension::Other("unknown@example.org".into(), vec![0xff, 0]),
        b"\0\0\0\x13unknown@example.org\0\0\0\x02\xff\0",
    )?;
    let mut reader = Decoder::from_bytes(b"\0\0\0\x01b\0\0\0\0")?;
    assert!(matches!(
        VendorExtension::decode(&mut reader),
        Err(Error::Label(_))
    ));
    let mut reader = Decoder::from_bytes(b"\0\0\0\x10ping@openssh.com\0\0\0\x02\x30\0")?;
    assert_eq!(
        VendorExtension::decode(&mut reader),
        Err(Error::TrailingData { remaining: 1 })
    );

    // A manually constructed catch-all cannot impersonate a known variant.
    for tag in ["ping@openssh.com", "invalid", "a@b@c.org"] {
        let value = VendorExtension::Other(tag.into(), vec![]);
        assert!(matches!(value.encoded_len(), Err(Error::Label(_))));
        let mut buf = Vec::new();
        assert!(matches!(value.encode(&mut buf), Err(Error::Label(_))));
        assert!(buf.is_empty());
    }
    let tag = format!("{}@a.b", "x".repeat(61));
    let mut bytes = tag.encode_vec()?;
    0u32.encode(&mut bytes)?;
    let mut reader = Decoder::from_bytes(&bytes)?;
    assert_eq!(VendorExtension::decode(&mut reader), Err(Error::Length));
    Ok(())
}

#[cfg(feature = "alloc")]
#[test]
fn preserve_long_tag_in_prefixed_container() -> Result<()> {
    #[derive(Debug, PartialEq, Encode, Decode)]
    #[ssh(tag = "string", length_prefixed, body = "length_prefixed")]
    enum Message {
        #[ssh(tag = "known")]
        Known,
        #[ssh(other)]
        Other(String, Vec<u8>),
    }

    let mut bytes = [0; 4 + 4 + 65 + 4];
    bytes[3] = 73;
    bytes[7] = 65;
    bytes[8..73].fill(b'x');
    round_trip(Message::Other("x".repeat(65), vec![]), &bytes)
}
