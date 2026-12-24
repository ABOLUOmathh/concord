use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use concord_common::{Address, DialCx, Initiator, Outbound, PacketBuf, recv_packet, send_packet};
use concord_config::{Capabilities, ProxyParse, parse_proxy};
use serde_json::{Value, json};
use shadowsocks::crypto::v1::Cipher;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use super::frame::{bootstrap, tests::pack, unpack};
use super::material::{Material, Net};
use super::uot_version;

const PASSWORD: &str = "hunter2:03aabbcc";
const FAKE_TCP: &str = "474554";

fn example() -> Address {
    Address::Domain("example.com".into(), 443)
}

pub(crate) async fn within<F: Future>(f: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(5), f)
        .await
        .expect("timed out")
}

fn node(port: u16, extra: Value) -> Value {
    let node = json!({"name": "x", "type": "xhttp", "server": "127.0.0.1", "port": port,
        "password": PASSWORD, "fake-net": {"tcp": FAKE_TCP}});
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

pub(crate) fn env() -> concord_common::DialEnv {
    crate::testing::test_env_with(Arc::new(crate::testing::LoopbackHop::default()))
}

pub(crate) async fn listen() -> (TcpListener, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

fn server_material(password: &str) -> Material {
    Material::new("", password, &Default::default()).unwrap()
}

fn fill(buf: &mut [u8]) {
    for (i, b) in buf.iter_mut().enumerate() {
        *b = i as u8;
    }
}

/// The client's bootstrap as a server reads it off the socket, with its decrypter.
async fn read_head(sock: &mut TcpStream, m: &Material) -> (Vec<u8>, Cipher) {
    let mut head = vec![0; 128 + 16 + 1];
    sock.read_exact(&mut head).await.unwrap();
    let rest = usize::from(head[144]) + 1 + 16;
    head.resize(head.len() + rest, 0);
    sock.read_exact(&mut head[145..]).await.unwrap();
    let iv = head[head.len() - 16..].to_vec();
    (head, m.ctr(&iv).unwrap())
}

async fn read_plain(sock: &mut TcpStream, dec: &mut Cipher, len: usize) -> Vec<u8> {
    let mut buf = vec![0; len];
    sock.read_exact(&mut buf).await.unwrap();
    assert!(dec.decrypt_packet(&mut buf));
    buf
}

/// The server's reply bootstrap followed by `data` under its keystream.
fn reply(m: &Material, data: &[u8]) -> (Vec<u8>, Cipher) {
    let (mut out, mut enc) = bootstrap(m, Net::Tcp, &mut fill).unwrap();
    let mut body = data.to_vec();
    enc.encrypt_packet(&mut body);
    out.extend_from_slice(&body);
    (out, enc)
}

#[tokio::test]
async fn connect_sends_the_bootstrap_and_destination_at_once() {
    let (listener, port) = listen().await;
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let m = server_material(PASSWORD);
        let (head, mut dec) = read_head(&mut sock, &m).await;
        let dest = read_plain(&mut sock, &mut dec, 15).await;
        (head, dest, m.identity())
    });
    let outbound = outbound(port, json!({})).unwrap();
    let env = env();
    let cx = DialCx::new(&env, Initiator::App, None);
    within(async {
        let _stream = outbound.connect(&cx, &example()).await.unwrap();
        let (head, dest, identity) = server.await.unwrap();
        assert_eq!(head.len(), 165);
        assert_eq!(head[..3], [0x47, 0x45, 0x54]);
        assert_eq!(head[128..144], identity);
        assert_eq!(head[144..149], [3, 0xaa, 0xbb, 0xcc, 16]);
        assert_eq!(dest, b"\x03\x0bexample.com\x01\xbb");
    })
    .await;
}

#[tokio::test]
async fn data_round_trips_both_ways() {
    let (listener, port) = listen().await;
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let m = server_material(PASSWORD);
        let (_, mut dec) = read_head(&mut sock, &m).await;
        read_plain(&mut sock, &mut dec, 15).await;
        let sm = server_material("hunter2:021122");
        let (mut out, mut enc) = bootstrap(&sm, Net::Tcp, &mut fill).unwrap();
        sock.write_all(&out).await.unwrap();
        out.clear();
        let mut total = 0;
        while total < 4 + 100 * 1024 {
            let mut buf = vec![0; 8192];
            let n = sock.read(&mut buf).await.unwrap();
            assert!(n > 0);
            buf.truncate(n);
            assert!(dec.decrypt_packet(&mut buf));
            enc.encrypt_packet(&mut buf);
            sock.write_all(&buf).await.unwrap();
            total += n;
        }
    });
    let outbound = outbound(port, json!({})).unwrap();
    let env = env();
    let cx = DialCx::new(&env, Initiator::App, None);
    within(async {
        let stream = outbound.connect(&cx, &example()).await.unwrap();
        let (mut rd, mut wr) = tokio::io::split(stream);
        let payload: Vec<u8> = (0..4 + 100 * 1024).map(|i| (i % 251) as u8).collect();
        let sent = payload.clone();
        let writer = async move {
            wr.write_all(b"ping").await.unwrap();
            wr.write_all(&sent[4..]).await.unwrap();
            wr.flush().await.unwrap();
            wr
        };
        let reader = async move {
            let mut got = vec![0; 4];
            rd.read_exact(&mut got).await.unwrap();
            assert_eq!(got, b"ping");
            got.resize(payload.len(), 0);
            rd.read_exact(&mut got[4..]).await.unwrap();
            assert_eq!(got[4..], payload[4..]);
        };
        let _ = tokio::join!(writer, reader);
        server.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn a_server_bootstrap_split_into_single_bytes_parses() {
    let (listener, port) = listen().await;
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let m = server_material(PASSWORD);
        read_head(&mut sock, &m).await;
        let sm = server_material("hunter2:021122");
        let (out, _) = reply(&sm, b"slow");
        for byte in out {
            sock.write_all(&[byte]).await.unwrap();
            sock.flush().await.unwrap();
        }
        sock
    });
    let outbound = outbound(port, json!({})).unwrap();
    let env = env();
    let cx = DialCx::new(&env, Initiator::App, None);
    within(async {
        let mut stream = outbound.connect(&cx, &example()).await.unwrap();
        let mut got = [0; 4];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"slow");
        drop(server.await.unwrap());
    })
    .await;
}

#[tokio::test]
async fn a_wrong_server_identity_is_an_error() {
    let (listener, port) = listen().await;
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        read_head(&mut sock, &server_material(PASSWORD)).await;
        let other = server_material("other:021122");
        let (out, _) = reply(&other, b"nope");
        sock.write_all(&out).await.unwrap();
        sock
    });
    let outbound = outbound(port, json!({})).unwrap();
    let env = env();
    let cx = DialCx::new(&env, Initiator::App, None);
    within(async {
        let mut stream = outbound.connect(&cx, &example()).await.unwrap();
        let mut got = [0; 4];
        let err = stream.read_exact(&mut got).await.unwrap_err();
        assert_eq!(err.to_string(), "xhttp: identity mismatch");
        drop(server.await.unwrap());
    })
    .await;
}

#[tokio::test]
async fn the_next_connection_sends_the_learned_session_blob() {
    let (listener, port) = listen().await;
    let server = tokio::spawn(async move {
        let m = server_material(PASSWORD);
        let (mut first, _) = listener.accept().await.unwrap();
        read_head(&mut first, &m).await;
        let (out, _) = reply(&server_material("hunter2:021122"), b"x");
        first.write_all(&out).await.unwrap();
        let (mut second, _) = listener.accept().await.unwrap();
        let (head, _) = read_head(&mut second, &m).await;
        (head, first)
    });
    let outbound = outbound(port, json!({})).unwrap();
    let env = env();
    let cx = DialCx::new(&env, Initiator::App, None);
    within(async {
        let mut first = outbound.connect(&cx, &example()).await.unwrap();
        let mut got = [0; 1];
        first.read_exact(&mut got).await.unwrap();
        let _second = outbound.connect(&cx, &example()).await.unwrap();
        let (head, _first) = server.await.unwrap();
        assert_eq!(head.len(), 128 + 16 + 3 + 1 + 16);
        assert_eq!(head[144..148], [2, 0x11, 0x22, 16]);
    })
    .await;
}

#[test]
fn h_is_refused() {
    let err = outbound(1, json!({"h": "x"})).err().unwrap();
    assert_eq!(err, "heysocks xhttp: option h is not supported");
}

#[test]
fn a_bad_password_is_refused() {
    let err = outbound(7, json!({"password": "nocolon"})).err().unwrap();
    assert_eq!(
        err,
        "heysocks xhttp 127.0.0.1:7 initialize cipher: xhttp: password must contain key:session"
    );
}

#[test]
fn e_true_is_accepted() {
    assert!(outbound(1, json!({"e": true})).is_ok());
}

#[tokio::test]
async fn server_eof_after_data_is_a_clean_eof() {
    let (listener, port) = listen().await;
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let (_, mut dec) = read_head(&mut sock, &server_material(PASSWORD)).await;
        read_plain(&mut sock, &mut dec, 15).await;
        let (out, _) = reply(&server_material("hunter2:021122"), b"bye");
        sock.write_all(&out).await.unwrap();
    });
    let outbound = outbound(port, json!({})).unwrap();
    let env = env();
    let cx = DialCx::new(&env, Initiator::App, None);
    within(async {
        let mut stream = outbound.connect(&cx, &example()).await.unwrap();
        let mut all = Vec::new();
        stream.read_to_end(&mut all).await.unwrap();
        assert_eq!(all, b"bye");
        server.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn eof_during_the_server_bootstrap_is_named() {
    let (listener, port) = listen().await;
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let (_, mut dec) = read_head(&mut sock, &server_material(PASSWORD)).await;
        // Drain the destination so closing sends a FIN, not a reset.
        read_plain(&mut sock, &mut dec, 15).await;
        sock.write_all(&[7; 10]).await.unwrap();
    });
    let outbound = outbound(port, json!({})).unwrap();
    let env = env();
    let cx = DialCx::new(&env, Initiator::App, None);
    within(async {
        let mut stream = outbound.connect(&cx, &example()).await.unwrap();
        let err = stream.read(&mut [0; 16]).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
        assert!(
            err.to_string().contains("xhttp: read server bootstrap"),
            "{err}"
        );
        server.await.unwrap();
    })
    .await;
}

#[test]
fn uot_version_zero_is_current_not_legacy() {
    assert_eq!(uot_version(0), 2);
    assert_eq!(uot_version(1), 1);
    assert_eq!(uot_version(2), 2);
    assert_eq!(uot_version(3), 2);
}

/// Accepts one UoT connection and returns what the destination and the first packet carried.
async fn uot_server(listener: TcpListener, host: &'static str, rest: usize) -> Vec<u8> {
    let (mut sock, _) = listener.accept().await.unwrap();
    let (_, mut dec) = read_head(&mut sock, &server_material(PASSWORD)).await;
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
        let mut pkt = PacketBuf::with_headroom(session.headroom());
        pkt.extend_from_slice(b"ping");
        send_packet(&*session, &mut pkt, &hint).await.unwrap();
        server.await.unwrap()
    })
    .await
}

#[tokio::test]
async fn uot_version_zero_sends_the_current_request() {
    let extra = json!({"udp-over-tcp": true, "udp-over-tcp-version": 0});
    let got = uot_flow(extra, "sp.v2.udp-over-tcp.arpa", 21).await;
    assert_eq!(
        hex::encode(got),
        concat!("00", "01010101010035", "00010101010035", "0004", "70696e67")
    );
}

#[tokio::test]
async fn uot_version_one_is_legacy() {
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

async fn send_to(session: &dyn concord_common::PacketSession, payload: &[u8], dst: &Address) {
    let mut pkt = PacketBuf::with_headroom(session.headroom());
    pkt.extend_from_slice(payload);
    send_packet(session, &mut pkt, dst).await.unwrap();
}

fn good_reply(payload: &[u8]) -> Vec<u8> {
    pack(&server_material("hunter2:021122"), payload, &mut fill).unwrap()
}

#[tokio::test]
async fn native_udp_round_trips() {
    let (server, port) = udp_server().await;
    let outbound = outbound(port, json!({})).unwrap();
    let env = env();
    let cx = DialCx::new(&env, Initiator::App, None);
    within(async {
        let hint = Address::new("1.1.1.1", 53);
        let session = outbound.associate(&cx, &hint).await.unwrap();
        send_to(&*session, b"ping", &hint).await;
        let m = server_material(PASSWORD);
        let mut buf = vec![0; 2048];
        let (n, peer) = server.recv_from(&mut buf).await.unwrap();
        assert_eq!(unpack(&m, &buf[..n]).unwrap(), b"ping");
        server.send_to(&good_reply(b"pong"), peer).await.unwrap();
        let (got, from) = recv_packet(&*session).await.unwrap();
        assert_eq!(got.as_slice(), b"pong");
        assert_eq!(from, hint);
        // The reply taught the client the server's session blob.
        send_to(&*session, b"again", &hint).await;
        let (n, _) = server.recv_from(&mut buf).await.unwrap();
        assert_eq!(buf[144..148], [2, 0x11, 0x22, 16]);
        assert_eq!(unpack(&m, &buf[..n]).unwrap(), b"again");
    })
    .await;
}

#[test]
fn native_udp_is_one_destination_per_session() {
    // Native datagrams carry no address, so the tunnel must keep one session per destination.
    assert!(
        !outbound(1, json!({"udp-over-tcp": false}))
            .unwrap()
            .multi_destination_udp()
    );
    // UoT packets carry an address each, so one session serves every destination.
    assert!(
        outbound(1, json!({"udp-over-tcp": true}))
            .unwrap()
            .multi_destination_udp()
    );
}

/// Native datagrams carry no address: whatever the caller names, the server sees only the
/// payload. The tunnel keeps one session per destination (see the test above); this reuses a
/// session only to check the wire form.
#[tokio::test]
async fn native_udp_datagrams_carry_no_address() {
    let (server, port) = udp_server().await;
    let outbound = outbound(port, json!({})).unwrap();
    let env = env();
    let cx = DialCx::new(&env, Initiator::App, None);
    within(async {
        let hint = Address::new("1.1.1.1", 53);
        let session = outbound.associate(&cx, &hint).await.unwrap();
        let m = server_material(PASSWORD);
        let mut buf = vec![0; 2048];
        for dst in [
            Address::new("8.8.8.8", 53),
            Address::new("example.com", 443),
        ] {
            send_to(&*session, b"payload", &dst).await;
            let (n, _) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(unpack(&m, &buf[..n]).unwrap(), b"payload");
        }
    })
    .await;
}

#[tokio::test]
async fn a_bad_native_udp_reply_is_dropped() {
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
        let wrong = pack(&server_material("other:021122"), b"evil", &mut fill).unwrap();
        server.send_to(&wrong, peer).await.unwrap();
        server.send_to(b"short", peer).await.unwrap();
        server.send_to(&good_reply(b"pong"), peer).await.unwrap();
        let (got, _) = recv_packet(&*session).await.unwrap();
        assert_eq!(got.as_slice(), b"pong");
        // The session still sends.
        send_to(&*session, b"more", &hint).await;
        server.recv_from(&mut buf).await.unwrap();
    })
    .await;
}
