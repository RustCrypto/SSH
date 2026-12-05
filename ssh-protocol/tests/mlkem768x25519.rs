//! RFC 10042 interoperability with OpenSSH and peer input validation.

#![cfg(feature = "mlkem768x25519-sha256")]
#![allow(clippy::unwrap_used, reason = "tests")]

use chacha20::{ChaCha20Rng, rand_core::SeedableRng};
use ssh_protocol::{
    Decode, Decoder, Encode, encoding,
    kex::{
        Kex, MlKem768X25519, Transcript,
        mlkem768x25519::{Error, Init},
    },
};

const INIT_LEN: usize = 4 + 1216;
const REPLY_LEN: usize = 4 + 1120;

fn rng(role: u8) -> ChaCha20Rng {
    ChaCha20Rng::from_seed([role; 32])
}

fn encode_into(value: &impl Encode, mut rest: &mut [u8]) {
    value.encode(&mut rest).unwrap();
    assert!(rest.is_empty());
}

fn encoded<const N: usize>(value: &impl Encode) -> [u8; N] {
    let mut bytes = [0; N];
    encode_into(value, &mut bytes);
    bytes
}

fn decode<T: Decode<Error = encoding::Error>>(bytes: &[u8]) -> encoding::Result<T> {
    let mut reader = Decoder::from_bytes(bytes)?;
    let value = T::decode(&mut reader)?;
    reader.finish(value)
}

#[test]
fn openssh_both_roles() {
    check_openssh_exchange::<MlKem768X25519>();
}

fn check_openssh_exchange<K: Kex>() {
    // The adjacent C generator obtains the fixture fields, K, and H from OpenSSH 10.6p2.
    let fixture = include_bytes!("fixtures/openssh-mlkem768x25519.bin");
    let mut reader = Decoder::from_bytes(fixture).unwrap();
    let (client_transcript, server_transcript) = {
        let mut fields = [[0; 256]; 4];
        let [vc, vs, ic, is] = fields
            .each_mut()
            .map(|buf| reader.read_string_bytes(buf).unwrap());
        let transcript = || Transcript::<K>::new(vc, vs, ic, is).unwrap();
        (transcript(), transcript())
    };
    let mut host_key = [0; 256];
    let host_key = reader.read_string_bytes(&mut host_key).unwrap();
    let init_start = fixture.len() - reader.remaining_len();
    let openssh_init = K::Init::decode(&mut reader).unwrap();
    let reply_start = fixture.len() - reader.remaining_len();
    let openssh_reply = K::Reply::decode(&mut reader).unwrap();
    let reply_end = fixture.len() - reader.remaining_len();
    let k = reader.read_prefixed(<[u8; 32]>::decode).unwrap();
    let h = reader.read_prefixed(<[u8; 32]>::decode).unwrap();
    reader.finish(()).unwrap();

    let (client, init) = K::start(&mut rng(b'C')).unwrap();
    let client_k = client.finish(&openssh_reply).unwrap();
    assert_eq!(encoded::<INIT_LEN>(&init), fixture[init_start..reply_start]);
    assert_eq!(client_k.as_ref(), k);
    assert_eq!(
        client_transcript
            .finish(host_key, &init, &openssh_reply, &client_k)
            .unwrap()
            .as_slice(),
        h
    );

    let (reply, server_k) = K::respond(&mut rng(b'S'), &openssh_init).unwrap();
    assert_eq!(
        encoded::<REPLY_LEN>(&reply),
        fixture[reply_start..reply_end]
    );
    assert_eq!(server_k.as_ref(), k);
    assert_eq!(
        server_transcript
            .finish(host_key, &openssh_init, &reply, &server_k)
            .unwrap()
            .as_slice(),
        h
    );
}

#[test]
fn fields_require_exact_ssh_string_lengths() {
    fn check<T: Decode<Error = encoding::Error> + Encode>(field: &T, wire: &mut [u8]) {
        let size = wire.len() - 1; // one extra byte for the overlong string
        let len = u32::try_from(size - 4).unwrap();
        encode_into(field, &mut wire[..size]);
        assert_eq!(wire[..4], len.to_be_bytes());
        assert!(decode::<T>(&wire[..size - 1]).is_err());
        wire[..4].copy_from_slice(&(len - 1).to_be_bytes());
        assert!(decode::<T>(&wire[..size - 1]).is_err());
        wire[..4].copy_from_slice(&(len + 1).to_be_bytes());
        assert!(decode::<T>(wire).is_err());
    }
    let (_, init) = MlKem768X25519::start(&mut rng(b'C')).unwrap();
    let (reply, _) = MlKem768X25519::respond(&mut rng(b'S'), &init).unwrap();
    check(&init, &mut [0; INIT_LEN + 1]);
    check(&reply, &mut [0; REPLY_LEN + 1]);
}

#[test]
fn rejects_noncanonical_mlkem_encapsulation_key() {
    let (_, init) = MlKem768X25519::start(&mut rng(b'C')).unwrap();
    let mut wire = encoded::<INIT_LEN>(&init);
    wire[4..7].fill(0xff); // Two coefficients exceeding q.
    let init = decode::<Init>(&wire).unwrap();
    assert_eq!(
        MlKem768X25519::respond(&mut rng(b'S'), &init).unwrap_err(),
        Error::InvalidEncapsulationKey
    );
}

#[test]
fn both_roles_reject_noncontributory_x25519() {
    for low_order in [0, 1] {
        let (client, init) = MlKem768X25519::start(&mut rng(b'C')).unwrap();
        let (reply, _) = MlKem768X25519::respond(&mut rng(b'S'), &init).unwrap();
        let replace_point = |wire: &mut [u8]| {
            let point = wire.last_chunk_mut::<32>().unwrap();
            point.fill(0);
            point[0] = low_order;
        };
        let mut wire = encoded::<INIT_LEN>(&init);
        replace_point(&mut wire);
        assert_eq!(
            MlKem768X25519::respond(&mut rng(b'S'), &decode(&wire).unwrap()).unwrap_err(),
            Error::NonContributory
        );
        let mut wire = encoded::<REPLY_LEN>(&reply);
        replace_point(&mut wire);
        assert_eq!(
            client.finish(&decode(&wire).unwrap()).unwrap_err(),
            Error::NonContributory
        );
    }
}

#[test]
fn mlkem_decapsulation_preserves_implicit_rejection() {
    let (client, init) = MlKem768X25519::start(&mut rng(b'C')).unwrap();
    let (reply, server_k) = MlKem768X25519::respond(&mut rng(b'S'), &init).unwrap();
    let mut wire = encoded::<REPLY_LEN>(&reply);
    wire[4] ^= 1;
    let client_k = client.finish(&decode(&wire).unwrap()).unwrap();
    assert_ne!(client_k.as_ref(), server_k.as_ref());
}
