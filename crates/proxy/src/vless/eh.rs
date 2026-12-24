use std::sync::{Arc, Mutex};

use concord_common::sync::lock;
use md5::{Digest, Md5};

/// The `e`/`h` request extension, shared by every connection of one node: a reply's `h`
/// is what the node's next request sends.
pub(crate) struct Eh {
    e: bool,
    h: Option<Mutex<Vec<u8>>>,
}

impl Eh {
    pub(crate) fn new(e: bool, h: Option<Vec<u8>>) -> Option<Arc<Eh>> {
        (e || h.is_some()).then(|| {
            Arc::new(Eh {
                e,
                h: h.map(Mutex::new),
            })
        })
    }

    pub(crate) fn append(&self, user: &[u8; 16], header: &mut Vec<u8>) {
        if self.e {
            header.extend_from_slice(&Md5::digest(user));
        }
        if let Some(h) = &self.h {
            header.extend_from_slice(&lock(h));
        }
    }

    /// The server sends a new `h` only to a node configured with one.
    pub(crate) fn reads_reply(&self) -> bool {
        self.h.is_some()
    }

    pub(crate) fn replace_h(&self, h: Vec<u8>) {
        if let Some(slot) = &self.h {
            *lock(slot) = h;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use concord_common::Address;
    use serde_json::json;

    use super::*;

    impl Eh {
        pub(crate) fn current_h(&self) -> Option<Vec<u8>> {
            self.h.as_ref().map(|h| lock(h).clone())
        }
    }
    use crate::vless::{CMD_MUX, CMD_TCP};

    // Vectors from ABOLUOmathh/mihomo v1.19.35-custom.1, transport/vless Conn.sendRequest.
    const USER: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];
    const UUID_MD5: [u8; 16] = [
        0x6e, 0x83, 0x11, 0x16, 0x8e, 0xe1, 0x6d, 0x6a, 0xa1, 0xaa, 0x48, 0xc6, 0x41, 0x45, 0x00,
        0x3c,
    ];

    fn legacy() -> Vec<u8> {
        let mut v = vec![0x00];
        v.extend_from_slice(&USER);
        v.extend_from_slice(&[0x00, 0x01, 0x01, 0xbb, 0x01, 1, 2, 3, 4]);
        v
    }

    fn header(eh: Option<Arc<Eh>>, command: u8) -> Vec<u8> {
        let mut head =
            crate::vless::request_header(&USER, None, command, &Address::new("1.2.3.4", 443))
                .unwrap();
        if let Some(eh) = eh {
            eh.append(&USER, &mut head);
        }
        head
    }

    #[test]
    fn nothing_configured_builds_no_state() {
        assert!(Eh::new(false, None).is_none());
        assert_eq!(header(None, CMD_TCP), legacy());
    }

    #[test]
    fn e_only_appends_uuid_md5() {
        assert_eq!(
            header(Eh::new(true, None), CMD_TCP),
            [legacy(), UUID_MD5.to_vec()].concat()
        );
    }

    #[test]
    fn h_only_appends_h_verbatim() {
        let eh = Eh::new(false, Some(vec![0x03, 0xaa, 0xbb, 0xcc]));
        assert_eq!(
            header(eh, CMD_TCP),
            [legacy(), vec![0x03, 0xaa, 0xbb, 0xcc]].concat()
        );
    }

    #[test]
    fn e_and_h_append_md5_then_h() {
        let eh = Eh::new(true, Some(vec![0x03, 0xaa, 0xbb, 0xcc]));
        assert_eq!(
            header(eh, CMD_TCP),
            [legacy(), UUID_MD5.to_vec(), vec![0x03, 0xaa, 0xbb, 0xcc]].concat()
        );
    }

    #[test]
    fn mux_header_appends_after_the_command() {
        let head = header(Eh::new(true, None), CMD_MUX);
        assert_eq!(head.len(), 1 + 16 + 1 + 1 + 16);
        assert_eq!(&head[19..], &UUID_MD5);
    }

    #[test]
    fn stored_h_is_sent_next() {
        let eh = Eh::new(false, Some(vec![0x03, 0xaa, 0xbb, 0xcc])).unwrap();
        eh.replace_h(vec![0x02, 0xde, 0xad]);
        assert_eq!(
            header(Some(eh.clone()), CMD_TCP),
            [legacy(), vec![0x02, 0xde, 0xad]].concat()
        );
        assert_eq!(eh.current_h(), Some(vec![0x02, 0xde, 0xad]));
        assert!(eh.reads_reply());
        assert!(!Eh::new(true, None).unwrap().reads_reply());
    }

    /// A reply that lands while a later connection is still dialing reaches that connection,
    /// as mihomo takes `h` at the first write, past the TLS handshake.
    #[tokio::test]
    async fn a_reply_during_another_dial_reaches_that_dial() {
        use concord_common::{DialCx, Initiator};
        use concord_config::{Capabilities, ProxyParse, parse_proxy};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let target = Address::new("127.0.0.1", 53);
        let expect = |h: Vec<u8>, payload: &[u8]| {
            let mut head = crate::vless::request_header(&USER, None, CMD_TCP, &target).unwrap();
            Eh::new(true, Some(h)).unwrap().append(&USER, &mut head);
            [head, payload.to_vec()].concat()
        };
        let want_a = expect(vec![0x03, 0xaa, 0xbb, 0xcc], b"a");
        let want_b = expect(vec![0x02, 0xde, 0xad], b"b");
        let (b_held, b_held_rx) = tokio::sync::oneshot::channel();
        let (a_read, a_read_rx) = tokio::sync::oneshot::channel::<()>();
        let (config, _) = concord_test_support::localhost_tls(rustls::DEFAULT_VERSIONS);
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let server = tokio::spawn(async move {
            let (b_raw, _) = listener.accept().await.unwrap();
            b_held.send(()).unwrap();
            let (a_raw, _) = listener.accept().await.unwrap();
            let mut a = acceptor.accept(a_raw).await.unwrap();
            let mut got = vec![0; want_a.len()];
            a.read_exact(&mut got).await.unwrap();
            assert_eq!(got, want_a);
            a.write_all(&[0, 0, 2, 0xde, 0xad, b'A']).await.unwrap();
            a.flush().await.unwrap();
            a_read_rx.await.unwrap();
            let mut b = acceptor.accept(b_raw).await.unwrap();
            let mut got = vec![0; want_b.len()];
            b.read_exact(&mut got).await.unwrap();
            b.write_all(&[0, 0, 0, b'B']).await.unwrap();
            b.flush().await.unwrap();
            (got, want_b)
        });
        let node = json!({"name": "v", "type": "vless", "server": "127.0.0.1", "port": port,
            "uuid": "00112233-4455-6677-8899-aabbccddeeff", "tls": true, "servername": "localhost",
            "skip-cert-verify": true, "e": true, "h": "03aabbcc"});
        let ProxyParse::Ok(def) =
            parse_proxy(node.as_object().unwrap(), &Capabilities::full()).unwrap()
        else {
            panic!("quarantined")
        };
        let ctx = crate::ctx::BuildCtx::new(
            concord_tls::TrustStore::new(b"", Vec::new()),
            crate::testing::test_tasks(),
        );
        let outbound = crate::build_outbound(&def, &ctx).unwrap();
        let env = crate::testing::test_env_with(Arc::new(crate::testing::LoopbackHop::default()));
        let cx = DialCx::new(&env, Initiator::App, None);
        let b_flow = async {
            let mut b = outbound.connect(&cx, &target).await.unwrap();
            b.write_all(b"b").await.unwrap();
            let mut reply = [0; 1];
            b.read_exact(&mut reply).await.unwrap();
        };
        let a_flow = async {
            b_held_rx.await.unwrap();
            let mut a = outbound.connect(&cx, &target).await.unwrap();
            a.write_all(b"a").await.unwrap();
            let mut reply = [0; 1];
            a.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"A");
            a_read.send(()).unwrap();
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(b_flow, a_flow);
        })
        .await
        .unwrap();
        let (got, want_b) = server.await.unwrap();
        assert_eq!(got, want_b);
    }
}
