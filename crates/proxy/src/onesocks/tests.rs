use std::collections::HashSet;
use std::sync::Arc;

use concord_common::{
    Address, DialCx, Initiator, Outbound, PacketBuf, PacketSession, recv_packet, send_packet,
};
use concord_config::{Capabilities, ProxyParse, parse_proxy};
use serde_json::{Value, json};
use shadowsocks::crypto::v1::Cipher;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use super::udp::OneSocksUdp;
use super::wire::{Key, Padding, head, open_datagram};
use crate::addr_codec::SOCKS;
use crate::dgram::{Encoder, Opener};
use crate::heysocks::tests::{env, listen, within};

const PASSWORD: &str = "hunter2";

fn example() -> Address {
    Address::Domain("example.com".into(), 443)
}

fn node(port: u16, extra: Value) -> Value {
    let node = json!({"name": "x", "type": "onesocks", "server": "127.0.0.1", "port": port,
        "password": PASSWORD});
    node.as_object()
        .unwrap()
        .clone()
        .into_iter()
        .chain(extra.as_object().unwrap().clone())
        .collect()
}

fn outbound(port: u16, extra: Value) -> Result<Arc<dyn Outbound>, String> {
    let node = node(port, extra);
    let ProxyParse::Ok(def) =
        parse_proxy(node.as_object().unwrap(), &Capabilities::full()).unwrap()
    else {
        panic!("quarantined")
    };
    let ctx = crate::ctx::BuildCtx::new(
        concord_tls::TrustStore::new(b"", Vec::new()),
        crate::testing::test_tasks(),
    );
    crate::build_outbound(&def, &ctx).map_err(|err| err.to_string())
}

fn key() -> Key {
    Key::new("", PASSWORD).unwrap()
}

fn fill(buf: &mut [u8]) {
    for (i, b) in buf.iter_mut().enumerate() {
        *b = 0x80 + i as u8;
    }
}

/// The client header as a server reads it: the padding length, and the decrypter.
async fn read_head(sock: &mut TcpStream, key: &Key) -> (u8, Cipher) {
    let mut two = [0; 2];
    sock.read_exact(&mut two).await.unwrap();
    assert_eq!(two[0], 1);
    let mut rest = vec![0; usize::from(two[1]) + 16 + 1 + 16];
    sock.read_exact(&mut rest).await.unwrap();
    let verify = usize::from(two[1]);
    assert_eq!(rest[verify..verify + 16], key.verify());
    assert_eq!(rest[verify + 16], 16);
    let iv = &rest[verify + 17..];
    (two[1], key.ctr(iv).unwrap())
}

async fn read_plain(sock: &mut TcpStream, dec: &mut Cipher, len: usize) -> Vec<u8> {
    let mut buf = vec![0; len];
    sock.read_exact(&mut buf).await.unwrap();
    assert!(dec.decrypt_packet(&mut buf));
    buf
}

/// A server header, then `data` under its keystream.
fn reply(key: &Key, pad: u8, data: &[u8]) -> Vec<u8> {
    let (mut out, mut enc) = head(key, pad, &mut fill).unwrap();
    let mut body = data.to_vec();
    enc.encrypt_packet(&mut body);
    out.extend_from_slice(&body);
    out
}

#[tokio::test]
async fn tcp_first_flight_decrypts_to_the_destination() {
    let (listener, port) = listen().await;
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let key = key();
        let (pad, mut dec) = read_head(&mut sock, &key).await;
        let dest = read_plain(&mut sock, &mut dec, 15).await;
        let hello = read_plain(&mut sock, &mut dec, 5).await;
        sock.write_all(&reply(&key, 3, b"world")).await.unwrap();
        (pad, dest, hello)
    });
    let outbound = outbound(port, json!({"padding-len": "4-9"})).unwrap();
    let env = env();
    let cx = DialCx::new(&env, Initiator::App, None);
    within(async {
        let mut stream = outbound.connect(&cx, &example()).await.unwrap();
        stream.write_all(b"hello").await.unwrap();
        stream.flush().await.unwrap();
        let mut got = [0; 5];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"world");
        let (pad, dest, hello) = server.await.unwrap();
        assert!((4..9).contains(&pad), "padding {pad}");
        assert_eq!(dest, b"\x03\x0bexample.com\x01\xbb");
        assert_eq!(hello, b"hello");
    })
    .await;
}

#[tokio::test]
async fn tcp_server_head_split_into_single_bytes() {
    let (listener, port) = listen().await;
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let key = key();
        let (_, mut dec) = read_head(&mut sock, &key).await;
        read_plain(&mut sock, &mut dec, 15).await;
        for byte in reply(&key, 3, b"world") {
            sock.write_all(&[byte]).await.unwrap();
            sock.flush().await.unwrap();
        }
        sock.shutdown().await.ok();
    });
    let outbound = outbound(port, json!({})).unwrap();
    let env = env();
    let cx = DialCx::new(&env, Initiator::App, None);
    within(async {
        let mut stream = outbound.connect(&cx, &example()).await.unwrap();
        let mut got = [0; 5];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"world");
    })
    .await;
}

#[tokio::test]
async fn tcp_wrong_server_verify_fails_the_read() {
    let (listener, port) = listen().await;
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let (_, mut dec) = read_head(&mut sock, &key()).await;
        read_plain(&mut sock, &mut dec, 15).await;
        let other = Key::new("", "not-the-password").unwrap();
        sock.write_all(&reply(&other, 0, b"world")).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    });
    let outbound = outbound(port, json!({})).unwrap();
    let env = env();
    let cx = DialCx::new(&env, Initiator::App, None);
    within(async {
        let mut stream = outbound.connect(&cx, &example()).await.unwrap();
        let err = stream.read(&mut [0; 8]).await.unwrap_err();
        assert!(
            err.to_string().contains("onesocks: verification mismatch"),
            "{err}"
        );
    })
    .await;
}

#[tokio::test]
async fn eof_during_the_server_header_is_named() {
    let (listener, port) = listen().await;
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let (_, mut dec) = read_head(&mut sock, &key()).await;
        read_plain(&mut sock, &mut dec, 15).await;
        sock.write_all(&[1, 0, 9]).await.unwrap();
    });
    let outbound = outbound(port, json!({})).unwrap();
    let env = env();
    let cx = DialCx::new(&env, Initiator::App, None);
    within(async {
        let mut stream = outbound.connect(&cx, &example()).await.unwrap();
        let err = stream.read(&mut [0; 8]).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
        assert!(
            err.to_string().contains("onesocks: read server header"),
            "{err}"
        );
    })
    .await;
}

#[tokio::test]
async fn padding_varies_per_connection() {
    let (listener, port) = listen().await;
    let server = tokio::spawn(async move { padding_seen(listener).await });
    let outbound = outbound(port, json!({"padding-len": "8-64"})).unwrap();
    let env = env();
    let cx = DialCx::new(&env, Initiator::App, None);
    within(async {
        let mut open = Vec::new();
        for _ in 0..40 {
            open.push(outbound.connect(&cx, &example()).await.unwrap());
        }
        let seen = server.await.unwrap();
        assert_eq!(seen.len(), 40);
        assert!(seen.iter().all(|p| (8..=63).contains(p)), "{seen:?}");
        let distinct: HashSet<_> = seen.iter().collect();
        assert!(distinct.len() > 1, "{seen:?}");
    })
    .await;
}

async fn padding_seen(listener: TcpListener) -> Vec<u8> {
    let key = key();
    let mut seen = Vec::new();
    let mut socks = Vec::new();
    for _ in 0..40 {
        let (mut sock, _) = listener.accept().await.unwrap();
        let (pad, mut dec) = read_head(&mut sock, &key).await;
        read_plain(&mut sock, &mut dec, 15).await;
        seen.push(pad);
        socks.push(sock);
    }
    seen
}

#[test]
fn build_refuses_bad_options() {
    let cases = [
        (
            json!({"cipher": "rc4"}),
            "onesocks 127.0.0.1:1 initialize cipher: onesocks: unsupported cipher \"rc4\"",
        ),
        (
            json!({"padding-len": "5"}),
            "onesocks 127.0.0.1:1 parse padding-len: onesocks: padding-len must be like xx-xx",
        ),
        (
            json!({"udp-over-tcp": true, "udp-over-tcp-version": 3}),
            "onesocks 127.0.0.1:1 unsupported udp-over-tcp-version 3",
        ),
        (
            json!({"cipher": "rc4", "udp-over-tcp": true, "udp-over-tcp-version": 3}),
            "onesocks 127.0.0.1:1 unsupported udp-over-tcp-version 3",
        ),
        (
            json!({"cipher": "rc4", "padding-len": "5"}),
            "onesocks 127.0.0.1:1 parse padding-len: onesocks: padding-len must be like xx-xx",
        ),
    ];
    for (extra, want) in cases {
        let err = outbound(1, extra.clone()).err().unwrap_or_default();
        assert_eq!(err, want, "{extra}");
    }
    assert!(outbound(1, json!({"udp-over-tcp-version": 3})).is_ok());
    for version in 0..=2 {
        let extra = json!({"udp-over-tcp": true, "udp-over-tcp-version": version});
        assert!(outbound(1, extra).is_ok(), "version {version}");
    }
}

/// Accepts one UoT connection and returns the first packet after the destination magic.
async fn uot_server(listener: TcpListener, host: &'static str, rest: usize) -> Vec<u8> {
    let (mut sock, _) = listener.accept().await.unwrap();
    let (_, mut dec) = read_head(&mut sock, &key()).await;
    let dest = read_plain(&mut sock, &mut dec, 4 + host.len()).await;
    assert_eq!(dest[0], 3);
    assert_eq!(&dest[2..2 + host.len()], host.as_bytes());
    read_plain(&mut sock, &mut dec, rest).await
}

async fn uot_flow(extra: Value, host: &'static str, rest: usize) -> Vec<u8> {
    let (listener, port) = listen().await;
    let server = tokio::spawn(uot_server(listener, host, rest));
    let outbound = outbound(port, extra).unwrap();
    let env = env();
    let cx = DialCx::new(&env, Initiator::App, None);
    within(async {
        let hint = Address::new("1.1.1.1", 53);
        let session = outbound.associate(&cx, &hint).await.unwrap();
        send_to(&*session, b"ping", &hint).await;
        server.await.unwrap()
    })
    .await
}

#[tokio::test]
async fn uot_version_0_and_2_use_current_uot_and_1_uses_legacy() {
    for version in [0, 2] {
        let extra = json!({"udp-over-tcp": true, "udp-over-tcp-version": version});
        let got = uot_flow(extra, "sp.v2.udp-over-tcp.arpa", 21).await;
        assert_eq!(
            hex::encode(got),
            concat!("00", "01010101010035", "00010101010035", "0004", "70696e67"),
            "version {version}"
        );
    }
    let extra = json!({"udp-over-tcp": true, "udp-over-tcp-version": 1});
    let got = uot_flow(extra, "sp.udp-over-tcp.arpa", 13).await;
    assert_eq!(hex::encode(got), "00010101010035000470696e67");
}

#[allow(clippy::disallowed_methods, reason = "a loopback socket")]
async fn udp_server() -> (UdpSocket, u16) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    (socket, port)
}

async fn send_to(session: &dyn PacketSession, payload: &[u8], dst: &Address) {
    let mut pkt = PacketBuf::with_headroom(session.headroom());
    pkt.extend_from_slice(payload);
    send_packet(session, &mut pkt, dst).await.unwrap();
}

/// A server datagram: header, then `plain` under its keystream.
fn datagram(key: &Key, pad: u8, plain: &[u8]) -> Vec<u8> {
    reply(key, pad, plain)
}

fn from_source(src: &Address, payload: &[u8]) -> Vec<u8> {
    let mut plain = Vec::new();
    SOCKS.write(src, &mut plain).unwrap();
    plain.extend_from_slice(payload);
    datagram(&key(), 2, &plain)
}

/// What a server reads of a client datagram: the destination and the payload.
fn read_datagram(buf: &[u8]) -> (Address, Vec<u8>) {
    let mut pkt = buf.to_vec();
    let at = open_datagram(&key(), &mut pkt).unwrap();
    let (dst, used) = SOCKS.parse(&pkt[at..]).unwrap().unwrap();
    (dst, pkt[at + used..].to_vec())
}

#[tokio::test]
async fn native_udp_round_trip_matches_the_wire() {
    let (server, port) = udp_server().await;
    let outbound = outbound(port, json!({"padding-len": "4-9"})).unwrap();
    let env = env();
    let cx = DialCx::new(&env, Initiator::App, None);
    within(async {
        let dst = Address::new("1.2.3.4", 53);
        let session = outbound.associate(&cx, &dst).await.unwrap();
        send_to(&*session, b"ping", &dst).await;
        let mut buf = vec![0; 2048];
        let (n, peer) = server.recv_from(&mut buf).await.unwrap();
        assert!((4..9).contains(&buf[1]), "padding {}", buf[1]);
        assert_eq!(read_datagram(&buf[..n]), (dst, b"ping".to_vec()));
        let source = Address::new("8.8.8.8", 53);
        server
            .send_to(&from_source(&source, b"pong"), peer)
            .await
            .unwrap();
        let (got, from) = recv_packet(&*session).await.unwrap();
        assert_eq!(got.as_slice(), b"pong");
        assert_eq!(from, source);
    })
    .await;
}

#[tokio::test]
async fn native_udp_padding_varies_per_datagram() {
    let (server, port) = udp_server().await;
    let outbound = outbound(port, json!({"padding-len": "8-64"})).unwrap();
    let env = env();
    let cx = DialCx::new(&env, Initiator::App, None);
    within(async {
        let dst = Address::new("1.2.3.4", 53);
        let session = outbound.associate(&cx, &dst).await.unwrap();
        let mut seen = HashSet::new();
        for _ in 0..20 {
            send_to(&*session, b"ping", &dst).await;
            let mut buf = vec![0; 2048];
            let (n, _) = server.recv_from(&mut buf).await.unwrap();
            assert!(n > 2, "short datagram");
            assert!((8..=63).contains(&buf[1]), "padding {}", buf[1]);
            seen.insert(buf[1]);
        }
        assert!(seen.len() > 1, "padding was picked once: {seen:?}");
    })
    .await;
}

#[tokio::test]
async fn native_udp_two_destinations_share_a_session() {
    let (server, port) = udp_server().await;
    let outbound = outbound(port, json!({})).unwrap();
    assert!(outbound.multi_destination_udp());
    let env = env();
    let cx = DialCx::new(&env, Initiator::App, None);
    within(async {
        let a = Address::new("1.1.1.1", 53);
        let b = Address::new("2001:db8::1", 443);
        let session = outbound.associate(&cx, &a).await.unwrap();
        let mut buf = vec![0; 2048];
        for (dst, payload) in [(&a, &b"one"[..]), (&b, &b"two"[..])] {
            send_to(&*session, payload, dst).await;
            let (n, peer) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(read_datagram(&buf[..n]), (dst.clone(), payload.to_vec()));
            server
                .send_to(&from_source(dst, payload), peer)
                .await
                .unwrap();
            let (got, from) = recv_packet(&*session).await.unwrap();
            assert_eq!(got.as_slice(), payload);
            assert_eq!(&from, dst);
        }
    })
    .await;
}

#[tokio::test]
async fn native_udp_bad_replies_are_dropped() {
    let (server, port) = udp_server().await;
    let outbound = outbound(port, json!({})).unwrap();
    let env = env();
    let cx = DialCx::new(&env, Initiator::App, None);
    within(async {
        let hint = Address::new("1.1.1.1", 53);
        let session = outbound.associate(&cx, &hint).await.unwrap();
        send_to(&*session, b"ping", &hint).await;
        let mut buf = vec![0; 2048];
        let (_, peer) = server.recv_from(&mut buf).await.unwrap();
        let other = Key::new("", "not-the-password").unwrap();
        let mut plain = Vec::new();
        SOCKS.write(&hint, &mut plain).unwrap();
        plain.extend_from_slice(b"evil");
        let domain = {
            let mut plain = Vec::new();
            SOCKS.write(&example(), &mut plain).unwrap();
            plain.extend_from_slice(b"evil");
            datagram(&key(), 0, &plain)
        };
        for bad in [datagram(&other, 0, &plain), domain, vec![1]] {
            server.send_to(&bad, peer).await.unwrap();
            server
                .send_to(&from_source(&hint, b"pong"), peer)
                .await
                .unwrap();
            let (got, from) = recv_packet(&*session).await.unwrap();
            assert_eq!(got.as_slice(), b"pong");
            assert_eq!(from, hint);
        }
    })
    .await;
}

#[test]
fn open_names_the_source_failures() {
    let udp = OneSocksUdp::new(Arc::new(key()), Padding::parse("").unwrap());
    let open = |plain: &[u8]| {
        let mut pkt = PacketBuf::from_slice(&datagram(&key(), 0, plain));
        udp.open(&mut pkt).map_err(|err| err.to_string())
    };
    assert_eq!(
        open(b"\x03\x0bexample.com\x01\xbbx"),
        Err("onesocks: unsupported native UDP source address type 0x3".into())
    );
    assert_eq!(
        open(b"\x01\x01"),
        Err("onesocks: failed to parse native UDP source address".into())
    );
}

#[test]
fn encode_prepends_into_a_default_headroom_buffer() {
    let udp = OneSocksUdp::new(Arc::new(key()), Padding::parse("255-256").unwrap());
    let dst = Address::Domain("d".repeat(255).into(), 443);
    let mut pkt = PacketBuf::take();
    pkt.extend_from_slice(b"payload");
    udp.encode(&mut pkt, &dst).unwrap();
    // The framing must outgrow the default headroom, or prepend never relocates.
    assert!(
        pkt.as_slice().len() - 7 > PacketBuf::DEFAULT_HEADROOM,
        "framing {}",
        pkt.as_slice().len() - 7
    );
    assert_eq!(read_datagram(pkt.as_slice()), (dst, b"payload".to_vec()));
    assert_eq!(pkt.as_slice()[1], 255);
    // The codec's own opener reads what its encoder wrote.
    let mut back = PacketBuf::take();
    back.extend_from_slice(b"x");
    let dst = Address::new("1.2.3.4", 5);
    udp.encode(&mut back, &dst).unwrap();
    assert_eq!(udp.open(&mut back).unwrap(), dst);
    assert_eq!(back.as_slice(), b"x");
}
