//! Wire fields, skipped state, and fallible constructors without `alloc`.

#![cfg(feature = "derive")]

use ssh_encoding::{self as wire, Decode, Decoder, Encode, Error};

fn check_encoding<const N: usize>(value: &impl Encode, expected: [u8; N]) {
    assert_eq!(value.encoded_len(), Ok(N));
    let mut bytes = [0; N];
    let mut writer = bytes.as_mut_slice();
    assert_eq!(value.encode(&mut writer), Ok(()));
    assert!(writer.is_empty());
    assert_eq!(bytes, expected);
}

// Only the constructor can build this field. It has no codec or Default impl.
#[derive(Debug, PartialEq)]
struct Width(u8);

#[derive(Debug, PartialEq, Decode, Encode)]
#[ssh(crate = wire, error = RangeError, length_prefixed, try_new = Self::new)]
struct Range {
    start: u8,
    #[ssh(skip)]
    width: Width,
    #[ssh(length_prefixed)]
    end: u8,
}

struct Reversed;

impl Range {
    fn new(start: u8, end: u8) -> Result<Self, Reversed> {
        let width = end.checked_sub(start).ok_or(Reversed)?;
        Ok(Self {
            start,
            width: Width(width),
            end,
        })
    }
}

#[derive(Debug, PartialEq)]
enum RangeError {
    Wire(Error),
    Reversed,
}

impl From<Error> for RangeError {
    fn from(err: Error) -> Self {
        Self::Wire(err)
    }
}

impl From<Reversed> for RangeError {
    fn from(_: Reversed) -> Self {
        Self::Reversed
    }
}

#[test]
fn constructor_receives_only_wire_fields_in_order() {
    let bytes = [0, 0, 0, 6, 2, 0, 0, 0, 1, 7];
    let mut reader = Decoder::from_bytes(&bytes).unwrap();
    let value = Range::decode(&mut reader).unwrap();
    assert_eq!(reader.finish(value.width.0), Ok(5));
    check_encoding(&value, bytes);
}

#[test]
fn constructor_and_framing_errors_are_distinct() {
    let mut reader = Decoder::from_bytes(&[0, 0, 0, 6, 7, 0, 0, 0, 1, 2]).unwrap();
    assert_eq!(Range::decode(&mut reader), Err(RangeError::Reversed));
    assert_eq!(reader.finish(()), Err(Error::Failed));

    let mut reader = Decoder::from_bytes(&[0, 0, 0, 7, 2, 0, 0, 0, 1, 7, 0]).unwrap();
    assert_eq!(
        Range::decode(&mut reader),
        Err(RangeError::Wire(Error::TrailingData { remaining: 1 }))
    );
}

#[derive(Debug, Default, PartialEq)]
struct Cache(u8);

#[test]
fn skipped_tuple_fields_keep_their_indices() {
    #[derive(Debug, PartialEq, Decode, Encode)]
    struct Pair(u8, #[ssh(skip)] Cache, u8);

    check_encoding(&Pair(2, Cache(9), 7), [2, 7]);
    let mut reader = Decoder::from_bytes(&[2, 7]).unwrap();
    assert_eq!(Pair::decode(&mut reader), Ok(Pair(2, Cache(0), 7)));
}

#[test]
fn skipped_variant_fields_contribute_no_bytes() {
    #[derive(Debug, PartialEq, Decode, Encode)]
    #[repr(u8)]
    enum Packet {
        Data(#[ssh(skip)] Cache, u8) = 1,
    }

    #[derive(Debug, PartialEq, Decode, Encode)]
    #[ssh(tag = "string", body = "length_prefixed")]
    enum Request {
        #[ssh(tag = "a")]
        A {
            #[ssh(skip)]
            cache: Cache,
        },
    }

    check_encoding(&Packet::Data(Cache(9), 3), [1, 3]);
    let mut reader = Decoder::from_bytes(&[1, 3]).unwrap();
    assert_eq!(Packet::decode(&mut reader), Ok(Packet::Data(Cache(0), 3)));

    let bytes = [0, 0, 0, 1, b'a', 0, 0, 0, 0];
    check_encoding(&Request::A { cache: Cache(9) }, bytes);
    let mut reader = Decoder::from_bytes(&bytes).unwrap();
    assert_eq!(
        Request::decode(&mut reader),
        Ok(Request::A { cache: Cache(0) })
    );
}
