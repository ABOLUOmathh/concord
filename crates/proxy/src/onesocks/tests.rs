use std::collections::HashSet;
use std::sync::Arc;

use concord_common::{Address, DialCx, Initiator, Outbound};
use concord_config::{Capabilities, ProxyParse, parse_proxy};
use serde_json::{Value, json};
use shadowsocks::crypto::v1::Cipher;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::wire::{Key, head};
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
