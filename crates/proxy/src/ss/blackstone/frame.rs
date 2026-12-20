use std::fmt::Display;
use std::io;

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use bytes::BytesMut;
use concord_common::Address;
use rand::RngExt;

use super::key::BlackstoneKey;
use crate::addr_codec::SOCKS;

pub(super) const SALT_LEN: usize = 16;
pub(super) const TAG_LEN: usize = 16;
pub(super) const MAX_PAYLOAD: usize = 0xFFFF;
pub(super) const MAX_PADDING: usize = 900;
pub(super) const SESSION_CONTEXT: &str = "shadowsocks 2022 session subkey";
pub(super) const IDENTITY_CONTEXT: &str = "shadowsocks 2022 identity subkey";
const CLIENT_STREAM: u8 = 0;
const SERVER_STREAM: u8 = 1;
/// Type, timestamp, the request salt and the first payload's length.
const RESPONSE_HEADER_LEN: usize = 1 + 8 + SALT_LEN + 2;

fn invalid_data(message: impl Display) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("ss2022 BLACKSTONE: {message}"),
    )
}

fn too_long() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "ss2022 BLACKSTONE: frame too long",
    )
}

pub(super) fn subkey(psk: &[u8; 16], salt: &[u8; 16], context: &str) -> [u8; 16] {
    let mut key = [0; 16];
    blake3::Hasher::new_derive_key(context)
        .update(psk)
        .update(salt)
        .finalize_xof()
        .fill(&mut key);
    key
}

/// AES-128-GCM under the session subkey, its nonce a little-endian counter.
pub(super) struct Session {
    key: LessSafeKey,
    nonce: [u8; 12],
}

impl Session {
    pub(super) fn new(psk: &[u8; 16], salt: &[u8; 16]) -> io::Result<Session> {
        let key = UnboundKey::new(&AES_128_GCM, &subkey(psk, salt, SESSION_CONTEXT))
            .map_err(|_| io::Error::other("ss2022 BLACKSTONE: session key"))?;
        Ok(Session {
            key: LessSafeKey::new(key),
            nonce: [0; 12],
        })
    }

    pub(super) fn seal(&mut self, out: &mut Vec<u8>, plain: &[u8]) -> io::Result<()> {
        let start = out.len();
        out.extend_from_slice(plain);
        let tag = self
            .key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(self.nonce),
                Aad::empty(),
                out.get_mut(start..).unwrap_or_default(),
            )
            .map_err(|_| too_long())?;
        out.extend_from_slice(tag.as_ref());
        increment(&mut self.nonce);
        Ok(())
    }

    /// Opens `sealed` in place and returns the plaintext length.
    pub(super) fn open(&mut self, sealed: &mut [u8]) -> io::Result<usize> {
        let plain = self
            .key
            .open_in_place(
                Nonce::assume_unique_for_key(self.nonce),
                Aad::empty(),
                sealed,
            )
            .map_err(|_| invalid_data("decrypt failed"))?;
        let len = plain.len();
        increment(&mut self.nonce);
        Ok(len)
    }
}

fn increment(nonce: &mut [u8; 12]) {
    for byte in nonce {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            return;
        }
    }
}

/// How much of a first write the first flight carries; the rest follows as chunks.
pub(super) fn first_take(addr_len: usize, len: usize) -> usize {
    len.min(MAX_PAYLOAD.saturating_sub(addr_len + 2))
}

pub(super) fn padding_len(take: usize) -> usize {
    match take {
        0 => rand::rng().random_range(1..=MAX_PADDING),
        take if take < MAX_PADDING => rand::rng().random_range(0..=MAX_PADDING - take),
        _ => 0,
    }
}

/// The salt, the identity headers, then the sealed fixed and variable request headers,
/// with the writer session they leave behind.
pub(super) fn first_flight(
    key: &BlackstoneKey,
    salt: [u8; 16],
    now: u64,
    target: &Address,
    payload: &[u8],
    padding: usize,
) -> io::Result<(Vec<u8>, Session)> {
    let mut variable = Vec::with_capacity(SOCKS.len(target) + 2 + padding + payload.len());
    SOCKS.write(target, &mut variable)?;
    let padding_field = u16::try_from(padding).map_err(|_| too_long())?;
    variable.extend_from_slice(&padding_field.to_be_bytes());
    variable.resize(variable.len() + padding, 0);
    variable.extend_from_slice(payload);
    let variable_len = u16::try_from(variable.len()).map_err(|_| too_long())?;
    let mut fixed = Vec::with_capacity(1 + 8 + 2 + key.digest.len());
    fixed.push(CLIENT_STREAM);
    fixed.extend_from_slice(&now.to_be_bytes());
    fixed.extend_from_slice(&variable_len.to_be_bytes());
    fixed.extend_from_slice(&key.digest);
    let mut out = Vec::with_capacity(
        SALT_LEN * (1 + key.identities.len()) + fixed.len() + variable.len() + 2 * TAG_LEN,
    );
    out.extend_from_slice(&salt);
    for (identity, hash) in key.identities.iter().zip(&key.eih_hashes) {
        let mut block = aes::Block::from(*hash);
        aes::Aes128::new(&subkey(identity, &salt, IDENTITY_CONTEXT).into())
            .encrypt_block(&mut block);
        out.extend_from_slice(&block);
    }
    let mut session = Session::new(&key.master, &salt)?;
    session.seal(&mut out, &fixed)?;
    session.seal(&mut out, &variable)?;
    Ok((out, session))
}

pub(super) fn seal_chunk(session: &mut Session, out: &mut Vec<u8>, data: &[u8]) -> io::Result<()> {
    let len = u16::try_from(data.len()).map_err(|_| too_long())?;
    session.seal(out, &len.to_be_bytes())?;
    session.seal(out, data)
}

#[derive(Clone, Copy)]
enum Step {
    Salt,
    Header,
    First(usize),
    Length,
    Payload(usize),
}

/// The server's side of one connection, read frame by frame.
pub(super) struct Reader {
    master: [u8; 16],
    request_salt: [u8; 16],
    step: Step,
    session: Option<Session>,
}

impl Reader {
    pub(super) fn new(master: [u8; 16], request_salt: [u8; 16]) -> Reader {
        Reader {
            master,
            request_salt,
            step: Step::Salt,
            session: None,
        }
    }

    fn wanted(&self) -> usize {
        match self.step {
            Step::Salt => SALT_LEN,
            Step::Header => RESPONSE_HEADER_LEN + TAG_LEN,
            Step::Length => 2 + TAG_LEN,
            Step::First(len) | Step::Payload(len) => len + TAG_LEN,
        }
    }

    /// Takes every complete frame off the front of `input` and appends its plaintext to `plain`.
    pub(super) fn open(&mut self, input: &mut BytesMut, plain: &mut BytesMut) -> io::Result<()> {
        while input.len() >= self.wanted() {
            let mut frame = input.split_to(self.wanted());
            self.step = match (self.step, self.session.as_mut()) {
                (Step::Salt, _) => {
                    let salt = <[u8; 16]>::try_from(frame.as_ref())
                        .map_err(|_| invalid_data("response salt"))?;
                    self.session = Some(Session::new(&self.master, &salt)?);
                    Step::Header
                }
                (Step::Header, Some(session)) => {
                    let len = session
                        .open(&mut frame)
                        .map_err(|_| invalid_data("decrypt response header"))?;
                    self.header(frame.get(..len).unwrap_or_default())?
                }
                (Step::Length, Some(session)) => {
                    session
                        .open(&mut frame)
                        .map_err(|_| invalid_data("decrypt stream length"))?;
                    match frame.get(..2) {
                        Some(&[hi, lo]) if u16::from_be_bytes([hi, lo]) > 0 => {
                            Step::Payload(usize::from(u16::from_be_bytes([hi, lo])))
                        }
                        _ => return Err(invalid_data("zero-length stream chunk")),
                    }
                }
                (Step::First(_) | Step::Payload(_), Some(session)) => {
                    let len = session
                        .open(&mut frame)
                        .map_err(|_| invalid_data("decrypt response payload"))?;
                    plain.extend_from_slice(frame.get(..len).unwrap_or_default());
                    Step::Length
                }
                (_, None) => return Err(invalid_data("response cipher is not initialized")),
            };
        }
        Ok(())
    }

    /// The timestamp is not checked, as the HeySocks server's own reply does not keep to it.
    fn header(&self, header: &[u8]) -> io::Result<Step> {
        let kind = header.first().copied().unwrap_or_default();
        if kind != SERVER_STREAM {
            return Err(invalid_data(format!(
                "response header type {kind}, want {SERVER_STREAM}"
            )));
        }
        if header.get(9..9 + SALT_LEN) != Some(self.request_salt.as_slice()) {
            return Err(invalid_data("response request salt mismatch"));
        }
        match header.get(9 + SALT_LEN..) {
            Some(&[hi, lo]) => Ok(Step::First(usize::from(u16::from_be_bytes([hi, lo])))),
            _ => Err(invalid_data("response header length")),
        }
    }

    /// True where the server may end the stream: before its salt or between chunks.
    pub(super) fn at_boundary(&self, input: &[u8]) -> bool {
        input.is_empty() && matches!(self.step, Step::Salt | Step::Length)
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::digest::{SHA256, digest};
    use bytes::BytesMut;
    use concord_common::Address;

    use super::*;
    use crate::ss::blackstone::key::METHOD;

    // Vectors from ABOLUOmathh/mihomo v1.19.35-custom.1, transport/shadowsocks/heysocks2022.
    const V1_HEAD: &str = "33333333333333333333333333333333dd89dbc2574d58df4cfc1893a30b875605ee4a944e861ed122e96f54797e70488b6becf71fb751febab3db4f082de842baf4178b875cb7e32c7638";
    const V1_SHA256: &str = "8d9cb51a0a1ed69e03b95253d540d92ab7b985c4415514f5e63abe48bdd2dcfc";
    const V2_EIH: &str = "9702d0c7b72370d49b030fe33389351ac1492bbadc439861a997eb5b6ba044ab";
    const V4: &str = "55555555555555555555555555555555abe7e95700c6832199a3209eb6cb438dcaef683e83508fed44560f49fe58fc79ebf4b4b7ced3e807ac1895111ea9764200fbf6fbc8c91eea8783fc8ed022951934eb2587056986943cf653dc2acf7c40a5c1a0133fd6f1f3511b856622de9ca7b6c155e6b4a693dd";
    const V5: &str = "eb6d141c27ae57edd04a7d7600bbdd74d58cd8a54a1caa03cf09768758689bc31f76d86398";
    const NOW: u64 = 1_700_000_000;
    const SALT: [u8; 16] = [0x33; 16];

    fn key2() -> BlackstoneKey {
        BlackstoneKey::new(METHOD, "EREREREREREREREREREREQ==:IiIiIiIiIiIiIiIiIiIiIg==").unwrap()
    }

    fn target() -> Address {
        Address::Socket("1.1.1.1:80".parse().unwrap())
    }

    fn v1() -> (Vec<u8>, Session) {
        first_flight(&key2(), SALT, NOW, &target(), &[b'a'; 900], 0).unwrap()
    }

    fn opened(reader: &mut Reader, wire: &[u8]) -> io::Result<Vec<u8>> {
        let (mut input, mut plain) = (BytesMut::from(wire), BytesMut::new());
        reader.open(&mut input, &mut plain)?;
        assert!(input.is_empty());
        Ok(plain.to_vec())
    }

    fn response(kind: u8, first: &[u8], chunks: &[&[u8]]) -> Vec<u8> {
        let mut out = vec![0x55; 16];
        let mut session = Session::new(&[0x22; 16], &[0x55; 16]).unwrap();
        let mut header = vec![kind];
        header.extend_from_slice(&NOW.to_be_bytes());
        header.extend_from_slice(&SALT);
        header.extend_from_slice(&u16::try_from(first.len()).unwrap().to_be_bytes());
        session.seal(&mut out, &header).unwrap();
        session.seal(&mut out, first).unwrap();
        for chunk in chunks {
            session
                .seal(&mut out, &u16::try_from(chunk.len()).unwrap().to_be_bytes())
                .unwrap();
            session.seal(&mut out, chunk).unwrap();
        }
        out
    }

    #[test]
    fn first_flight_matches_mihomo() {
        let (packet, _) = v1();
        assert_eq!(packet.len(), 1000);
        assert_eq!(hex::encode(&packet[..75]), V1_HEAD);
        assert_eq!(hex::encode(digest(&SHA256, &packet)), V1_SHA256);
    }

    #[test]
    fn the_chunk_after_the_first_flight_matches_mihomo() {
        let (_, mut writer) = v1();
        let mut out = Vec::new();
        seal_chunk(&mut writer, &mut out, b"xyz").unwrap();
        assert_eq!(hex::encode(out), V5);
    }

    #[test]
    fn two_identity_headers_match_mihomo() {
        let key = BlackstoneKey::new(
            METHOD,
            "EREREREREREREREREREREQ==:RERERERERERERERERERERA==:IiIiIiIiIiIiIiIiIiIiIg==",
        )
        .unwrap();
        let (packet, _) = first_flight(&key, SALT, NOW, &target(), &[b'a'; 900], 0).unwrap();
        assert_eq!(hex::encode(&packet[16..48]), V2_EIH);
    }

    #[test]
    fn the_first_flight_lays_out_padding_then_payload() {
        let key = key2();
        let (mut packet, _) = first_flight(&key, SALT, NOW, &target(), b"abc", 5).unwrap();
        let mut session = Session::new(&key.master, &SALT).unwrap();
        let fixed_end = 32 + 27 + TAG_LEN;
        let fixed = &mut packet[32..fixed_end];
        assert_eq!(session.open(fixed).unwrap(), 27);
        assert_eq!(fixed[0], 0);
        assert_eq!(fixed[1..9], NOW.to_be_bytes());
        assert_eq!(fixed[9..11], 17u16.to_be_bytes());
        assert_eq!(fixed[11..27], key.digest);
        let variable = &mut packet[fixed_end..];
        let n = session.open(variable).unwrap();
        assert_eq!(
            hex::encode(&variable[..n]),
            "0101010101005000050000000000616263"
        );
    }

    #[test]
    fn first_take_leaves_room_for_the_header() {
        assert_eq!(first_take(7, 70_000), 65_526);
        assert_eq!(first_take(7, 10), 10);
    }

    #[test]
    fn padding_follows_the_payload_size() {
        let empty: Vec<usize> = (0..2000).map(|_| padding_len(0)).collect();
        assert!(empty.iter().all(|n| (1..=MAX_PADDING).contains(n)));
        // Reaching the upper bound is a chance event: with 20_000 uniform draws the miss
        // probability is (899/900)^20000, about 2e-10.
        assert!((0..20_000).any(|_| padding_len(0) == MAX_PADDING));
        assert!((0..2000).all(|_| padding_len(899) <= 1));
        assert!((0..2000).all(|_| padding_len(900) == 0));
        assert!((0..2000).all(|_| padding_len(65_526) == 0));
    }

    #[test]
    fn mihomo_response_opens_despite_a_skewed_timestamp() {
        let mut reader = Reader::new([0x22; 16], SALT);
        let plain = opened(&mut reader, &hex::decode(V4).unwrap()).unwrap();
        assert_eq!(plain, b"helloworld!");
    }

    #[test]
    fn a_response_read_one_byte_at_a_time_opens() {
        let mut reader = Reader::new([0x22; 16], SALT);
        let (mut input, mut plain) = (BytesMut::new(), BytesMut::new());
        for byte in hex::decode(V4).unwrap() {
            input.extend_from_slice(&[byte]);
            reader.open(&mut input, &mut plain).unwrap();
        }
        assert!(input.is_empty());
        assert_eq!(&plain[..], b"helloworld!");
    }

    #[test]
    fn a_response_for_another_request_is_refused() {
        let mut reader = Reader::new([0x22; 16], [0x34; 16]);
        let err = opened(&mut reader, &hex::decode(V4).unwrap()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("request salt mismatch"), "{err}");
    }

    #[test]
    fn a_zero_length_chunk_is_refused() {
        let mut reader = Reader::new([0x22; 16], SALT);
        let err = opened(&mut reader, &response(1, b"", &[b""])).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("zero-length"), "{err}");
    }

    #[test]
    fn a_client_header_type_is_refused() {
        let mut reader = Reader::new([0x22; 16], SALT);
        let err = opened(&mut reader, &response(0, b"", &[])).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("want 1"), "{err}");
    }

    #[test]
    fn eof_is_clean_only_between_frames() {
        let v4 = hex::decode(V4).unwrap();
        let mut reader = Reader::new([0x22; 16], SALT);
        let (mut input, mut plain) = (BytesMut::new(), BytesMut::new());
        assert!(reader.at_boundary(&input));
        input.extend_from_slice(&v4[..10]);
        reader.open(&mut input, &mut plain).unwrap();
        assert!(!reader.at_boundary(&input));
        input.extend_from_slice(&v4[10..]);
        reader.open(&mut input, &mut plain).unwrap();
        assert!(reader.at_boundary(&input));
        input.extend_from_slice(&[0]);
        reader.open(&mut input, &mut plain).unwrap();
        assert!(!reader.at_boundary(&input));
    }
}
