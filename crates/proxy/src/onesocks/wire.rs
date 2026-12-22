use std::io;
use std::sync::Arc;

use bytes::{Buf, BytesMut};
use md5::{Digest, Md5};
use rand::{Rng, RngExt};
use shadowsocks::crypto::CipherKind;
use shadowsocks::crypto::v1::Cipher;

use crate::ctx::BuildError;
use crate::heysocks::material::kdf;

const VERSION: u8 = 0x01;
const VERIFY_SUFFIX: &str = "_onesocks";
const VERIFY_LEN: usize = 16;
const IV_LEN: usize = 16;
/// The IV size byte a client writes in the header.
const IV_SIZE_BYTE: u8 = 0x10;
const MAX_PAD: u16 = 256;

fn err(message: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("onesocks: {message}"))
}

/// The AES-CTR key and verify block derived from the password.
pub(super) struct Key {
    kind: CipherKind,
    key: Vec<u8>,
    verify: [u8; VERIFY_LEN],
}

impl Key {
    /// `cipher` empty means `aes-128-ctr`; names are compared in upper case.
    pub(super) fn new(cipher: &str, password: &str) -> io::Result<Key> {
        let (kind, len) = match cipher.to_uppercase().as_str() {
            "" | "AES-128-CTR" => (CipherKind::AES_128_CTR, 16),
            "AES-192-CTR" => (CipherKind::AES_192_CTR, 24),
            "AES-256-CTR" => (CipherKind::AES_256_CTR, 32),
            _ => return Err(err(format!("unsupported cipher {cipher:?}"))),
        };
        let mut h = Md5::new();
        h.update(password.as_bytes());
        h.update(VERIFY_SUFFIX.as_bytes());
        Ok(Key {
            kind,
            key: kdf(password, len),
            verify: h.finalize().into(),
        })
    }

    pub(super) fn verify(&self) -> [u8; VERIFY_LEN] {
        self.verify
    }

    pub(super) fn ctr(&self, iv: &[u8]) -> io::Result<Cipher> {
        if iv.len() != IV_LEN {
            return Err(err(format!(
                "invalid AES-CTR IV length {}, want {IV_LEN}",
                iv.len()
            )));
        }
        Ok(Cipher::new(self.kind, &self.key, iv))
    }
}

/// The `padding-len` option: a length drawn from `[min, max)` on each pick.
#[derive(Clone)]
pub(super) struct Padding {
    range: Option<(u8, u16)>,
}

impl Padding {
    pub(super) fn parse(spec: &str) -> Result<Padding, BuildError> {
        let bad = |message: String| BuildError::invalid(message);
        let spec = if spec.is_empty() { "0-0" } else { spec };
        let parts: Vec<&str> = spec.split('-').collect();
        let [lo, hi] = parts.as_slice() else {
            return Err(bad("onesocks: padding-len must be like xx-xx".to_owned()));
        };
        let min: i64 = lo
            .parse()
            .map_err(|e| bad(format!("onesocks: parse padding minimum: {e}")))?;
        let max: i64 = hi
            .parse()
            .map_err(|e| bad(format!("onesocks: parse padding maximum: {e}")))?;
        if max.saturating_sub(min) <= 0 {
            return Ok(Padding { range: None });
        }
        let outside = || {
            bad(format!(
                "onesocks: padding-len {spec} reaches outside 0-255"
            ))
        };
        let min = u8::try_from(min).map_err(|_| outside())?;
        let max = u16::try_from(max)
            .ok()
            .filter(|m| *m <= MAX_PAD)
            .ok_or_else(outside)?;
        Ok(Padding {
            range: Some((min, max)),
        })
    }

    pub(super) fn pick(&self, rng: &mut impl Rng) -> u8 {
        match self.range {
            Some((min, max)) => u8::try_from(rng.random_range(u16::from(min)..max)).unwrap_or(0),
            None => 0,
        }
    }
}

/// The header, and the encrypter that continues after it. Random bytes are drawn padding
/// first, then the IV.
pub(super) fn head(
    key: &Key,
    pad: u8,
    fill: &mut dyn FnMut(&mut [u8]),
) -> io::Result<(Vec<u8>, Cipher)> {
    let pad_len = usize::from(pad);
    let mut out = Vec::with_capacity(2 + pad_len + VERIFY_LEN + 1 + IV_LEN);
    out.push(VERSION);
    out.push(pad);
    out.resize(2 + pad_len, 0);
    if let Some(p) = out.get_mut(2..) {
        fill(p);
    }
    out.extend_from_slice(&key.verify());
    out.push(IV_SIZE_BYTE);
    let mut iv = [0u8; IV_LEN];
    fill(&mut iv);
    out.extend_from_slice(&iv);
    let enc = key.ctr(&iv)?;
    Ok((out, enc))
}

/// Incremental parse of a server header from bytes as they arrive.
pub(super) struct HeadReader {
    key: Arc<Key>,
    acc: Vec<u8>,
    done: bool,
}

impl HeadReader {
    pub(super) fn new(key: Arc<Key>) -> Self {
        HeadReader {
            key,
            acc: Vec::new(),
            done: false,
        }
    }

    /// Consumes what it needs from the front of `input`; `Ok(None)` means more bytes are
    /// needed, `Ok(Some(decrypter))` means done and the rest of `input` is ciphertext.
    pub(super) fn feed(&mut self, input: &mut BytesMut) -> io::Result<Option<Cipher>> {
        if self.done {
            return Err(err("server header already complete"));
        }
        loop {
            let verify_at = self.acc.get(1).map(|&n| 2 + usize::from(n));
            let want = match verify_at {
                None => 2,
                Some(at) if self.acc.len() < at + VERIFY_LEN => at + VERIFY_LEN,
                Some(at) => at + VERIFY_LEN + 1 + IV_LEN,
            };
            let take = want.saturating_sub(self.acc.len()).min(input.len());
            self.acc
                .extend_from_slice(input.get(..take).unwrap_or_default());
            input.advance(take);
            if self.acc.len() < want {
                return Ok(None);
            }
            let Some(at) = verify_at else { continue };
            if self.acc.len() == at + VERIFY_LEN {
                let got = self.acc.get(at..).unwrap_or_default();
                if got != self.key.verify() {
                    return Err(err("verification mismatch"));
                }
                continue;
            }
            let iv = self.acc.get(at + VERIFY_LEN + 1..).unwrap_or_default();
            let dec = self.key.ctr(iv)?;
            self.done = true;
            return Ok(Some(dec));
        }
    }
}

/// Decrypts a native UDP datagram in place; returns the offset where the plaintext starts.
pub(super) fn open_datagram(key: &Key, pkt: &mut [u8]) -> io::Result<usize> {
    if pkt.len() < 2 {
        return Err(err("UDP packet too short"));
    }
    let verify_start = 2 + usize::from(pkt.get(1).copied().unwrap_or(0));
    let verify_end = verify_start + VERIFY_LEN;
    if verify_end >= pkt.len() {
        return Err(err("truncated UDP verification header"));
    }
    if pkt.get(verify_start..verify_end) != Some(&key.verify()[..]) {
        return Err(err("UDP verification mismatch"));
    }
    let iv_size = usize::from(pkt.get(verify_end).copied().unwrap_or(0));
    let iv_start = verify_end + 1;
    let iv_end = iv_start + iv_size;
    let Some(iv) = pkt.get(iv_start..iv_end) else {
        return Err(err("truncated UDP IV"));
    };
    let mut dec = key.ctr(iv)?;
    if let Some(plain) = pkt.get_mut(iv_end..)
        && !dec.decrypt_packet(plain)
    {
        return Err(err("UDP decrypt failed"));
    }
    Ok(iv_end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addr_codec::SOCKS;
    use concord_common::Address;

    const KDF16: &str = "2ab96390c7dbe3439de74d0c9b0b1767";
    const KDF24: &str = "2ab96390c7dbe3439de74d0c9b0b1767adf283c81bd98472";
    const KDF32: &str = "2ab96390c7dbe3439de74d0c9b0b1767adf283c81bd98472fc6d3a561d8b792b";
    const VERIFY: &str = "48a3a89b357c112ebb561d846aa5e3ea";
    const TCP: &str = "0105000102030448a3a89b357c112ebb561d846aa5e3ea1005060708090a0b0c0d0e0f10111213144db37de420a8f0e11e50819301fd50b34523f216";
    const TCPREPLY: &str =
        "010380818248a3a89b357c112ebb561d846aa5e3ea10838485868788898a8b8c8d8e8f9091924c774dbb09";
    const UDP: &str = "01074041424344454648a3a89b357c112ebb561d846aa5e3ea104748494a4b4c4d4e4f505152535455562fda1c29f2986a03e9252d";
    const UDPREPLY: &str = "010048a3a89b357c112ebb561d846aa5e3ea10c0c1c2c3c4c5c6c7c8c9cacbcccdcecf63a6fa1e764de7420a9e6e";
    const UDP256: &str =
        "010048a3a89b357c112ebb561d846aa5e3ea10000102030405060708090a0b0c0d0e0f2998ac";
    const UDP192: &str =
        "010048a3a89b357c112ebb561d846aa5e3ea10000102030405060708090a0b0c0d0e0f0af622";

    fn key() -> Key {
        Key::new("", "hunter2").unwrap()
    }

    fn seq(start: u8) -> impl FnMut(&mut [u8]) {
        let mut n = start;
        move |buf: &mut [u8]| {
            for b in buf {
                *b = n;
                n = n.wrapping_add(1);
            }
        }
    }

    fn socks(host: &str, port: u16) -> Vec<u8> {
        let mut out = Vec::new();
        let addr = Address::new(host, port);
        SOCKS.write(&addr, &mut out).unwrap();
        out
    }

    fn hx(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    #[test]
    fn key_matches_go_for_every_cipher() {
        for (name, want) in [
            ("", KDF16),
            ("aes-128-ctr", KDF16),
            ("AES-192-CTR", KDF24),
            ("aes-256-ctr", KDF32),
        ] {
            let k = Key::new(name, "hunter2").unwrap();
            assert_eq!(hex::encode(&k.key), want, "{name}");
            assert_eq!(hex::encode(k.verify()), VERIFY);
        }
    }

    #[test]
    fn unknown_cipher_is_named() {
        let e = Key::new("aes-128-gcm", "x").err().unwrap().to_string();
        assert_eq!(e, "onesocks: unsupported cipher \"aes-128-gcm\"");
    }

    #[test]
    fn tcp_head_matches_go() {
        let (mut out, mut enc) = head(&key(), 5, &mut seq(0)).unwrap();
        let mut body = socks("example.com", 443);
        enc.encrypt_packet(&mut body);
        out.extend_from_slice(&body);
        let mut hello = b"hello".to_vec();
        enc.encrypt_packet(&mut hello);
        out.extend_from_slice(&hello);
        assert_eq!(hex::encode(out), TCP);
    }

    fn read_reply(chunks: usize) {
        let wire = hx(TCPREPLY);
        let mut reader = HeadReader::new(Arc::new(key()));
        let mut input = BytesMut::new();
        let mut dec = None;
        let mut rest = Vec::new();
        for piece in wire.chunks(chunks) {
            if dec.is_some() {
                rest.extend_from_slice(piece);
                continue;
            }
            input.extend_from_slice(piece);
            dec = reader.feed(&mut input).unwrap();
            rest.extend_from_slice(&input.split());
        }
        let mut dec = dec.expect("header completes");
        assert!(dec.decrypt_packet(&mut rest));
        assert_eq!(rest, b"world");
    }

    #[test]
    fn server_head_parses_in_one_read() {
        read_reply(usize::MAX);
    }

    #[test]
    fn server_head_parses_byte_by_byte() {
        read_reply(1);
    }

    #[test]
    fn server_head_wrong_verify_is_refused() {
        let mut wire = hx(TCPREPLY);
        wire[5] ^= 1;
        let mut input = BytesMut::from(&wire[..]);
        let e = HeadReader::new(Arc::new(key())).feed(&mut input).err();
        assert_eq!(e.unwrap().to_string(), "onesocks: verification mismatch");
    }

    #[test]
    fn second_feed_is_refused() {
        let mut reader = HeadReader::new(Arc::new(key()));
        let mut input = BytesMut::from(&hx(TCPREPLY)[..]);
        assert!(reader.feed(&mut input).unwrap().is_some());
        let e = reader.feed(&mut input).err().unwrap();
        assert_eq!(e.to_string(), "onesocks: server header already complete");
    }

    #[test]
    fn udp_datagram_matches_go() {
        let (mut out, mut enc) = head(&key(), 7, &mut seq(0x40)).unwrap();
        let mut body = socks("1.2.3.4", 53);
        body.extend_from_slice(b"ping");
        enc.encrypt_packet(&mut body);
        out.extend_from_slice(&body);
        assert_eq!(hex::encode(out), UDP);
    }

    #[test]
    fn udp_reply_opens() {
        let mut pkt = hx(UDPREPLY);
        let at = open_datagram(&key(), &mut pkt).unwrap();
        let mut want = socks("8.8.8.8", 53);
        want.extend_from_slice(b"pong");
        assert_eq!(pkt[at..], want[..]);
    }

    #[test]
    fn udp_192_and_256_match_go() {
        for (cipher, wire) in [("aes-256-ctr", UDP256), ("aes-192-ctr", UDP192)] {
            let k = Key::new(cipher, "hunter2").unwrap();
            let mut pkt = hx(wire);
            let at = open_datagram(&k, &mut pkt).unwrap();
            assert_eq!(&pkt[at..], b"abc", "{cipher}");
        }
    }

    #[test]
    fn udp_open_errors_in_order() {
        let k = key();
        let open = |mut pkt: Vec<u8>| open_datagram(&k, &mut pkt).err().unwrap().to_string();
        assert_eq!(open(vec![1]), "onesocks: UDP packet too short");
        let good = hx(UDPREPLY);
        // 2 + padLen + 16 >= len
        assert_eq!(
            open(good[..18].to_vec()),
            "onesocks: truncated UDP verification header"
        );
        let mut bad = good.clone();
        bad[2] ^= 1;
        assert_eq!(open(bad), "onesocks: UDP verification mismatch");
        // The IV size byte runs past the end.
        let mut long = good.clone();
        long[18] = 0xff;
        assert_eq!(open(long), "onesocks: truncated UDP IV");
        let mut small = good.clone();
        small[18] = 8;
        assert_eq!(
            open(small),
            "onesocks: invalid AES-CTR IV length 8, want 16"
        );
    }

    #[test]
    fn padding_rules() {
        let mut rng = rand::rng();
        for spec in ["", "10-10", "9-3"] {
            let p = Padding::parse(spec).unwrap();
            assert!((0..100).all(|_| p.pick(&mut rng) == 0), "{spec:?}");
        }
        let p = Padding::parse("8-64").unwrap();
        let picks: Vec<u8> = (0..20_000).map(|_| p.pick(&mut rng)).collect();
        assert!(picks.iter().all(|n| (8..=63).contains(n)));
        assert!(picks.contains(&63) && picks.contains(&8));
        assert!(Padding::parse("0-256").is_ok());
        let e = Padding::parse("0-257").err().unwrap().to_string();
        assert_eq!(e, "onesocks: padding-len 0-257 reaches outside 0-255");
        for spec in ["8", "1-2-3"] {
            let e = Padding::parse(spec).err().unwrap().to_string();
            assert_eq!(e, "onesocks: padding-len must be like xx-xx");
        }
        let e = Padding::parse("a-3").err().unwrap().to_string();
        assert!(e.starts_with("onesocks: parse padding minimum: "), "{e}");
        let e = Padding::parse("3-b").err().unwrap().to_string();
        assert!(e.starts_with("onesocks: parse padding maximum: "), "{e}");
    }
}
