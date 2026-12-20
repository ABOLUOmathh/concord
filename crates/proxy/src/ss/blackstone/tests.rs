use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use aes::cipher::{BlockCipherDecrypt, KeyInit};
use concord_common::{Address, DialCx, Initiator, Outbound, PacketBuf, send_packet};
use concord_config::{Capabilities, ProxyParse, parse_proxy};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::frame::{IDENTITY_CONTEXT, SALT_LEN, Session, TAG_LEN, subkey};
use super::key::{BlackstoneKey, METHOD};
use crate::addr_codec::SOCKS;

const PASSWORD: &str = "EREREREREREREREREREREQ==:IiIiIiIiIiIiIiIiIiIiIg==";
const NOW: u64 = 1_700_000_000;

fn key() -> BlackstoneKey {
    BlackstoneKey::new(METHOD, PASSWORD).unwrap()
}

fn example() -> Address {
    Address::Domain("example.com".into(), 80)
}

async fn within<F: Future>(f: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(5), f)
        .await
        .expect("timed out")
}

fn outbound(port: u16, extra: Value) -> Result<Arc<dyn Outbound>, String> {
    let mut node = json!({"name": "b", "type": "ss", "server": "127.0.0.1", "port": port,
        "cipher": METHOD, "password": PASSWORD});
    node.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    let ProxyParse::Ok(def) =
        parse_proxy(node.as_object().unwrap(), &Capabilities::full()).unwrap()
    else {
        panic!("quarantined")
    };
    let ctx = crate::ctx::BuildCtx::new(
        concord_tls::TrustStore::new(b"", Vec::new()),
        crate::testing::test_tasks(),
    )
    .with_clock(Arc::new(|| {
        SystemTime::UNIX_EPOCH + Duration::from_secs(NOW)
    }));
    crate::build_outbound(&def, &ctx).map_err(|err| err.to_string())
}

fn env() -> concord_common::DialEnv {
    crate::testing::test_env_with(Arc::new(crate::testing::LoopbackHop::default()))
}

async fn listen() -> (TcpListener, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

/// The client's first flight, as a BLACKSTONE server reads it.
struct Request {
    salt: [u8; 16],
    target: Address,
    padding: usize,
    payload: Vec<u8>,
    session: Session,
}

async fn read_sealed(sock: &mut TcpStream, session: &mut Session, len: usize) -> Vec<u8> {
    let mut sealed = vec![0; len + TAG_LEN];
    sock.read_exact(&mut sealed).await.unwrap();
    let len = session.open(&mut sealed).unwrap();
    sealed.truncate(len);
    sealed
}

async fn read_request(sock: &mut TcpStream, key: &BlackstoneKey) -> Request {
    let mut salt = [0; SALT_LEN];
    sock.read_exact(&mut salt).await.unwrap();
    for (identity, hash) in key.identities.iter().zip(&key.eih_hashes) {
        let mut block = aes::Block::default();
        sock.read_exact(&mut block[..]).await.unwrap();
        aes::Aes128::new(&subkey(identity, &salt, IDENTITY_CONTEXT).into())
            .decrypt_block(&mut block);
        assert_eq!(<[u8; 16]>::from(block), *hash);
    }
    let mut session = Session::new(&key.master, &salt).unwrap();
    let fixed = read_sealed(sock, &mut session, 27).await;
    assert_eq!(fixed[0], 0);
    assert_eq!(fixed[1..9], NOW.to_be_bytes());
    assert_eq!(fixed[11..27], key.digest);
    let len = usize::from(u16::from_be_bytes([fixed[9], fixed[10]]));
    let variable = read_sealed(sock, &mut session, len).await;
    let (target, used) = SOCKS.parse(&variable).unwrap().unwrap();
    let padding = usize::from(u16::from_be_bytes([variable[used], variable[used + 1]]));
    let start = used + 2 + padding;
    assert!(variable[used + 2..start].iter().all(|b| *b == 0));
    Request {
        salt,
        target,
        padding,
        payload: variable[start..].to_vec(),
        session,
    }
}

async fn read_chunk(sock: &mut TcpStream, session: &mut Session) -> Option<Vec<u8>> {
    let mut head = [0; 2 + TAG_LEN];
    match sock.read_exact(&mut head).await {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return None,
        Err(err) => panic!("{err}"),
    }
    session.open(&mut head).unwrap();
    let len = usize::from(u16::from_be_bytes([head[0], head[1]]));
    Some(read_sealed(sock, session, len).await)
}

/// The request's payload and then its chunks, until `len` bytes have come.
async fn read_upload(sock: &mut TcpStream, request: &mut Request, len: usize) -> Vec<u8> {
    let mut got = std::mem::take(&mut request.payload);
    while got.len() < len {
        got.extend(read_chunk(sock, &mut request.session).await.unwrap());
    }
    got
}

fn response(request_salt: [u8; 16], first: &[u8], chunks: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![0x55; 16];
    let mut session = Session::new(&key().master, &[0x55; 16]).unwrap();
    let mut header = vec![1];
    header.extend_from_slice(&NOW.to_be_bytes());
    header.extend_from_slice(&request_salt);
    header.extend_from_slice(&u16::try_from(first.len()).unwrap().to_be_bytes());
    session.seal(&mut out, &header).unwrap();
    session.seal(&mut out, first).unwrap();
    for chunk in chunks {
        let len = u16::try_from(chunk.len()).unwrap().to_be_bytes();
        session.seal(&mut out, &len).unwrap();
        session.seal(&mut out, chunk).unwrap();
    }
    out
}

#[tokio::test]
async fn the_marker_or_e_selects_blackstone() {
    for extra in [
        json!({"password": format!("{PASSWORD}#BLACKSTONE")}),
        json!({"e": true}),
    ] {
        let (listener, port) = listen().await;
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut request = read_request(&mut sock, &key()).await;
            assert_eq!(request.target, example());
            assert_eq!(request.payload, b"GET");
            assert!(request.padding <= 897, "{}", request.padding);
            let reply = response(request.salt, b"hello", &[b"world"]);
            sock.write_all(&reply).await.unwrap();
            let more = read_chunk(&mut sock, &mut request.session).await;
            assert_eq!(more.unwrap(), b"more");
        });
        let outbound = outbound(port, extra).unwrap();
        let env = env();
        let cx = DialCx::new(&env, Initiator::App, None);
        within(async {
            let mut stream = outbound.connect(&cx, &example()).await.unwrap();
            stream.write_all(b"GET").await.unwrap();
            stream.flush().await.unwrap();
            let mut got = [0; 10];
            stream.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"helloworld");
            stream.write_all(b"more").await.unwrap();
            stream.flush().await.unwrap();
            server.await.unwrap();
        })
        .await;
    }
}

#[tokio::test]
async fn a_read_before_any_write_sends_an_empty_first_flight() {
    let (listener, port) = listen().await;
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let request = read_request(&mut sock, &key()).await;
        assert!(request.payload.is_empty());
        assert!((1..=900).contains(&request.padding), "{}", request.padding);
        sock.write_all(&response(request.salt, b"hi", &[]))
            .await
            .unwrap();
    });
    let outbound = outbound(port, json!({"e": true})).unwrap();
    let env = env();
    let cx = DialCx::new(&env, Initiator::App, None);
    within(async {
        let mut stream = outbound.connect(&cx, &example()).await.unwrap();
        let mut got = [0; 2];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hi");
        server.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn a_write_larger_than_the_first_flight_arrives_whole() {
    let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let (listener, port) = listen().await;
    let want = data.clone();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut request = read_request(&mut sock, &key()).await;
        assert_eq!(request.payload.len(), 0xFFFF - 15 - 2);
        let got = read_upload(&mut sock, &mut request, want.len()).await;
        assert!(got == want, "the upload differs");
    });
    let outbound = outbound(port, json!({"e": true})).unwrap();
    let env = env();
    let cx = DialCx::new(&env, Initiator::App, None);
    within(async {
        let mut stream = outbound.connect(&cx, &example()).await.unwrap();
        stream.write_all(&data).await.unwrap();
        stream.flush().await.unwrap();
        server.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn a_server_close_between_chunks_is_a_clean_eof() {
    let (listener, port) = listen().await;
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let request = read_request(&mut sock, &key()).await;
        sock.write_all(&response(request.salt, b"x", &[]))
            .await
            .unwrap();
        drop(sock);
        let (mut sock, _) = listener.accept().await.unwrap();
        let request = read_request(&mut sock, &key()).await;
        let reply = response(request.salt, b"x", &[b"yz"]);
        sock.write_all(&reply[..reply.len() - 10]).await.unwrap();
    });
    let outbound = outbound(port, json!({"e": true})).unwrap();
    let env = env();
    let cx = DialCx::new(&env, Initiator::App, None);
    within(async {
        let mut stream = outbound.connect(&cx, &example()).await.unwrap();
        stream.write_all(b"q").await.unwrap();
        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"x");

        let mut stream = outbound.connect(&cx, &example()).await.unwrap();
        stream.write_all(b"q").await.unwrap();
        let mut got = [0; 1];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"x");
        let err = stream.read(&mut [0; 8]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        server.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn split_halves_send_one_first_flight() {
    let (listener, port) = listen().await;
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut request = read_request(&mut sock, &key()).await;
        assert_eq!(read_upload(&mut sock, &mut request, 1).await, b"x");
        sock.write_all(&response(request.salt, b"ok", &[]))
            .await
            .unwrap();
        let extra = tokio::time::timeout(Duration::from_millis(200), sock.read(&mut [0; 1])).await;
        assert!(extra.is_err(), "a second flight or chunk arrived");
    });
    let outbound = outbound(port, json!({"e": true})).unwrap();
    let env = env();
    let cx = DialCx::new(&env, Initiator::App, None);
    within(async {
        let stream = outbound.connect(&cx, &example()).await.unwrap();
        let (mut read, mut write) = stream.into_split();
        let reader = tokio::spawn(async move {
            let mut got = [0; 2];
            read.read_exact(&mut got).await.unwrap();
            got
        });
        write.write_all(b"x").await.unwrap();
        write.flush().await.unwrap();
        assert_eq!(&reader.await.unwrap(), b"ok");
        server.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn udp_needs_udp_over_tcp() {
    let outbound = outbound(9, json!({"e": true})).unwrap();
    let env = env();
    let cx = DialCx::new(&env, Initiator::App, None);
    let Err(err) = outbound.associate(&cx, &Address::new("1.1.1.1", 53)).await else {
        panic!("associated without udp-over-tcp");
    };
    assert!(err.to_string().contains("enable udp-over-tcp"), "{err}");
}

#[tokio::test]
async fn udp_over_tcp_rides_the_blackstone_stream() {
    let (listener, port) = listen().await;
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut request = read_request(&mut sock, &key()).await;
        assert_eq!(
            request.target,
            Address::Domain("sp.udp-over-tcp.arpa".into(), 0)
        );
        let got = read_upload(&mut sock, &mut request, 13).await;
        assert_eq!(hex::encode(got), "00010101010035000470696e67");
    });
    let outbound = outbound(port, json!({"e": true, "udp-over-tcp": true})).unwrap();
    let env = env();
    let cx = DialCx::new(&env, Initiator::App, None);
    within(async {
        let hint = Address::new("1.1.1.1", 53);
        let session = outbound.associate(&cx, &hint).await.unwrap();
        let mut pkt = PacketBuf::with_headroom(session.headroom());
        pkt.extend_from_slice(b"ping");
        send_packet(&*session, &mut pkt, &hint).await.unwrap();
        server.await.unwrap();
    })
    .await;
}

#[test]
fn a_marker_with_another_cipher_is_a_build_error() {
    let extra = json!({"cipher": "aes-128-gcm", "password": "pw#BLACKSTONE"});
    let err = outbound(1, extra).err().expect("a build error");
    assert!(err.contains("#BLACKSTONE"), "{err}");
}

#[test]
fn e_with_a_single_key_is_a_build_error() {
    let extra = json!({"e": true, "password": "IiIiIiIiIiIiIiIiIiIiIg=="});
    let err = outbound(1, extra).err().expect("a build error");
    assert!(err.contains("identityPSK:masterPSK"), "{err}");
}
