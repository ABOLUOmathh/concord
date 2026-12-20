use std::io;

use bytes::{Buf, BytesMut};
use shadowsocks::crypto::v1::Cipher;

use super::material::{Material, Net};

pub(super) const FAKE_PREFIX: usize = 128;
pub(super) const IDENTITY_LEN: usize = 16;
pub(super) const IV_LEN: usize = 16;

fn err(message: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("xhttp: {message}"))
}

/// The bootstrap header, and the encrypter that continues after it. Random bytes are drawn
/// padding first, then the IV.
pub(super) fn bootstrap(
    m: &Material,
    net: Net,
    fill: &mut dyn FnMut(&mut [u8]),
) -> io::Result<(Vec<u8>, Cipher)> {
    let fake = m.fake(net);
    let session = m.session();
    let mut out = Vec::with_capacity(FAKE_PREFIX + IDENTITY_LEN + session.len() + 1 + IV_LEN);
    out.extend_from_slice(fake);
    out.resize(FAKE_PREFIX, 0);
    if let Some(pad) = out.get_mut(fake.len()..) {
        fill(pad);
    }
    out.extend_from_slice(&m.identity());
    out.extend_from_slice(&session);
    out.push(IV_LEN as u8);
    let mut iv = [0u8; IV_LEN];
    fill(&mut iv);
    out.extend_from_slice(&iv);
    let enc = m.ctr(&iv)?;
    Ok((out, enc))
}

/// What the bytes gathered so far still lack: the total length to reach next, and
/// whether that completes the header.
fn target(acc: &[u8]) -> (usize, bool, &'static str) {
    let head = FAKE_PREFIX + IDENTITY_LEN;
    let Some(&n) = acc.get(head) else {
        return (head + 1, false, "truncated identity");
    };
    let body_end = head + 1 + usize::from(n);
    let Some(&iv) = acc.get(body_end) else {
        return (body_end + 1, false, "truncated session body");
    };
    (body_end + 1 + usize::from(iv), true, "truncated IV")
}

fn check_identity(m: &Material, acc: &[u8]) -> io::Result<()> {
    let id = acc
        .get(FAKE_PREFIX..FAKE_PREFIX + IDENTITY_LEN)
        .unwrap_or_default();
    if id != m.identity() {
        return Err(err("identity mismatch"));
    }
    Ok(())
}

/// Stores the session blob and builds the decrypter from a complete header.
fn finish(m: &Material, acc: &[u8]) -> io::Result<Cipher> {
    let head = FAKE_PREFIX + IDENTITY_LEN;
    let n = usize::from(acc.get(head).copied().unwrap_or(0));
    let blob = acc.get(head..head + 1 + n).unwrap_or_default();
    let iv = acc.get(head + 1 + n + 1..).unwrap_or_default();
    let dec = m.ctr(iv)?;
    m.set_session(blob.to_vec())?;
    Ok(dec)
}

/// Incremental parse of a server bootstrap from bytes as they arrive.
pub(super) struct BootstrapReader {
    acc: Vec<u8>,
    done: bool,
}

impl BootstrapReader {
    pub(super) fn new() -> Self {
        BootstrapReader {
            acc: Vec::new(),
            done: false,
        }
    }

    /// Consumes what it needs from the front of `input`; `Ok(None)` means more bytes are
    /// needed, `Ok(Some(decrypter))` means done and the rest of `input` is ciphertext.
    pub(super) fn feed(
        &mut self,
        m: &Material,
        input: &mut BytesMut,
    ) -> io::Result<Option<Cipher>> {
        if self.done {
            return Err(err("bootstrap already complete"));
        }
        loop {
            let (want, last, _) = target(&self.acc);
            let take = want.saturating_sub(self.acc.len()).min(input.len());
            self.acc
                .extend_from_slice(input.get(..take).unwrap_or_default());
            input.advance(take);
            if self.acc.len() >= FAKE_PREFIX + IDENTITY_LEN {
                check_identity(m, &self.acc)?;
            }
            if self.acc.len() < want {
                return Ok(None);
            }
            if last {
                let dec = finish(m, &self.acc)?;
                self.done = true;
                return Ok(Some(dec));
            }
        }
    }
}

/// One datagram: bootstrap, then the payload under the same keystream.
#[allow(
    dead_code,
    reason = "native UDP and UDP over TCP use this in the UDP change"
)]
pub(super) fn pack(
    m: &Material,
    payload: &[u8],
    fill: &mut dyn FnMut(&mut [u8]),
) -> io::Result<Vec<u8>> {
    let (mut out, mut enc) = bootstrap(m, Net::Udp, fill)?;
    let start = out.len();
    out.extend_from_slice(payload);
    if let Some(body) = out.get_mut(start..) {
        enc.encrypt_packet(body);
    }
    Ok(out)
}

#[allow(
    dead_code,
    reason = "native UDP and UDP over TCP use this in the UDP change"
)]
pub(super) fn unpack(m: &Material, packet: &[u8]) -> io::Result<Vec<u8>> {
    if packet.len() < FAKE_PREFIX + IDENTITY_LEN + 2 {
        return Err(err(format!("packet too short: {}", packet.len())));
    }
    let mut input = BytesMut::from(packet);
    let mut reader = BootstrapReader::new();
    let Some(mut dec) = reader.feed(m, &mut input)? else {
        return Err(err(target(&reader.acc).2));
    };
    let mut plain = input.to_vec();
    if !dec.decrypt_packet(&mut plain) {
        return Err(err("decrypt failed"));
    }
    Ok(plain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::heysocks::material::{Material, tests::golden};

    const TCP: &str = "474554000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c999a09724026b815281c9e3cca32fddd03aabbcc107d7e7f808182838485868788898a8b8c10f0999d3df80ca3a049bf833b095fbba7f34839c82b1b8823887ea68a";
    const UDP: &str = "deadbeef0708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182999a09724026b815281c9e3cca32fddd03aabbcc10838485868788898a8b8c8d8e8f9091924e7c4ff71dbf00a05b4c25";
    const UDPREPLY: &str = "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf999a09724026b815281c9e3cca32fddd02112210c0c1c2c3c4c5c6c7c8c9cacbcccdcecf12c19c71";

    fn seq(start: u8) -> impl FnMut(&mut [u8]) {
        let mut n = start;
        move |buf: &mut [u8]| {
            for b in buf {
                *b = n;
                n = n.wrapping_add(1);
            }
        }
    }

    #[test]
    fn tcp_bootstrap_and_stream_match_go() {
        let m = golden();
        let (mut out, mut enc) = bootstrap(&m, Net::Tcp, &mut seq(0)).unwrap();
        let mut rest = vec![3, 11];
        rest.extend_from_slice(b"example.com");
        rest.extend_from_slice(&[1, 0xbb]);
        enc.encrypt_packet(&mut rest);
        out.extend_from_slice(&rest);
        let mut data = b"hello heysocks".to_vec();
        enc.encrypt_packet(&mut data);
        out.extend_from_slice(&data);
        assert_eq!(hex::encode(out), TCP);
    }

    #[test]
    fn udp_pack_matches_go() {
        let m = golden();
        let got = pack(&m, b"udp payload", &mut seq(7)).unwrap();
        assert_eq!(hex::encode(got), UDP);
    }

    #[test]
    fn udp_unpack_learns_the_session() {
        let m = golden();
        let reply = hex::decode(UDPREPLY).unwrap();
        assert_eq!(unpack(&m, &reply).unwrap(), b"pong");
        assert_eq!(hex::encode(m.session()), "021122");
    }

    #[test]
    fn bootstrap_reader_parses_the_go_header_byte_by_byte() {
        let m = golden();
        let reply = hex::decode(UDPREPLY).unwrap();
        let mut reader = BootstrapReader::new();
        let mut dec = None;
        for (i, b) in reply.iter().enumerate() {
            let mut input = BytesMut::from(&[*b][..]);
            dec = reader.feed(&m, &mut input).unwrap();
            if dec.is_some() {
                assert_eq!(i, 163);
                assert!(input.is_empty());
                break;
            }
            assert!(input.is_empty());
        }
        let tail = reply.get(164..).unwrap();
        let mut dec = dec.unwrap();
        let mut body = tail.to_vec();
        assert!(dec.decrypt_packet(&mut body));
        assert_eq!(body, b"pong");
        assert_eq!(hex::encode(m.session()), "021122");
    }

    #[test]
    fn bootstrap_reader_leaves_ciphertext_in_the_input() {
        let m = golden();
        let reply = hex::decode(UDPREPLY).unwrap();
        let mut input = BytesMut::from(&reply[..]);
        let mut dec = BootstrapReader::new()
            .feed(&m, &mut input)
            .unwrap()
            .unwrap();
        assert_eq!(input.len(), 4);
        let mut body = input.to_vec();
        assert!(dec.decrypt_packet(&mut body));
        assert_eq!(body, b"pong");
    }

    #[test]
    fn wrong_identity_is_refused() {
        let m = golden();
        let other = Material::new("", "other:00", &Default::default()).unwrap();
        let pkt = pack(&other, b"x", &mut seq(0)).unwrap();
        assert_eq!(
            unpack(&m, &pkt).unwrap_err().to_string(),
            "xhttp: identity mismatch"
        );
        let mut input = BytesMut::from(&pkt[..]);
        let e = BootstrapReader::new().feed(&m, &mut input).err().unwrap();
        assert_eq!(e.to_string(), "xhttp: identity mismatch");
    }

    #[test]
    fn short_packet_is_refused() {
        let m = golden();
        let e = unpack(&m, &[0u8; 145]).unwrap_err();
        assert_eq!(e.to_string(), "xhttp: packet too short: 145");
    }

    #[test]
    fn truncated_headers_are_named() {
        let m = golden();
        let reply = hex::decode(UDPREPLY).unwrap();
        let e = unpack(&m, &reply[..reply.len() - 6]).unwrap_err();
        assert_eq!(e.to_string(), "xhttp: truncated IV");
    }

    fn server_header(m: &Material, iv_size: usize) -> Vec<u8> {
        let mut h = vec![0u8; FAKE_PREFIX];
        h.extend_from_slice(&m.identity());
        h.extend_from_slice(&[2, 0x11, 0x22, iv_size as u8]);
        h.extend(std::iter::repeat_n(7u8, iv_size));
        h
    }

    #[test]
    fn feed_after_completion_is_an_error() {
        let m = golden();
        let reply = hex::decode(UDPREPLY).unwrap();
        let mut input = BytesMut::from(&reply[..]);
        let mut reader = BootstrapReader::new();
        assert!(reader.feed(&m, &mut input).unwrap().is_some());
        let e = reader.feed(&m, &mut input).err().unwrap();
        assert_eq!(e.to_string(), "xhttp: bootstrap already complete");
    }

    #[test]
    fn a_bad_iv_size_leaves_the_session_unchanged() {
        let m = golden();
        let before = m.session();
        for size in [0usize, 255] {
            let mut input = BytesMut::from(&server_header(&m, size)[..]);
            assert!(BootstrapReader::new().feed(&m, &mut input).is_err());
            assert_eq!(m.session(), before);
            assert!(unpack(&m, &server_header(&m, size)).is_err());
            assert_eq!(m.session(), before);
        }
    }

    #[test]
    fn a_failed_parse_leaves_the_session_unchanged() {
        let m = golden();
        let before = m.session();
        let other = Material::new("", "other:00", &Default::default()).unwrap();
        let mut input = BytesMut::from(&server_header(&other, 16)[..]);
        assert!(BootstrapReader::new().feed(&m, &mut input).is_err());
        assert_eq!(m.session(), before);
    }
}
