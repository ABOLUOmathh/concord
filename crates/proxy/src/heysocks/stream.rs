use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::{Buf, BytesMut};
use concord_common::{Address, Stream};
use rand::Rng;
use shadowsocks::crypto::v1::Cipher;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::frame::{BootstrapReader, bootstrap};
use super::material::{Material, Net};
use crate::addr_codec::SOCKS;

/// Parses the header a server sends before its keystream starts.
pub(crate) trait ServerHead: Send + Unpin + 'static {
    /// Prefix of read errors before the head is complete, e.g. "xhttp: read server bootstrap".
    const STEP: &'static str;
    /// Consumes what it needs from the front of `input`; `Ok(None)` wants more bytes and
    /// `Ok(Some(dec))` means done, with the rest of `input` ciphertext.
    fn feed(&mut self, input: &mut BytesMut) -> io::Result<Option<Cipher>>;
}

/// A client connection whose first flight carries a header, then one AES-CTR keystream per
/// direction.
pub(crate) struct CtrStream<S, H> {
    inner: S,
    enc: Cipher,
    dec: Option<Cipher>,
    server: H,
    out: Vec<u8>,
    sent: usize,
    input: BytesMut,
}

impl<S: AsyncRead + AsyncWrite + Unpin, H: ServerHead> CtrStream<S, H> {
    /// Writes and flushes `head`, which already holds any encrypted first flight.
    pub(crate) async fn open(
        mut inner: S,
        head: Vec<u8>,
        enc: Cipher,
        server: H,
    ) -> io::Result<Self> {
        inner.write_all(&head).await?;
        inner.flush().await?;
        Ok(CtrStream {
            inner,
            enc,
            dec: None,
            server,
            out: Vec::new(),
            sent: 0,
            input: BytesMut::new(),
        })
    }
}

/// The xstream server bootstrap parser.
pub(super) struct XhttpHead {
    material: Arc<Material>,
    reader: BootstrapReader,
}

impl ServerHead for XhttpHead {
    const STEP: &'static str = "xhttp: read server bootstrap";

    fn feed(&mut self, input: &mut BytesMut) -> io::Result<Option<Cipher>> {
        self.reader.feed(&self.material, input)
    }
}

/// An xstream client connection: the bootstrap and destination go out when it opens.
pub(super) type HeySocksStream<S> = CtrStream<S, XhttpHead>;

/// Opens an xstream connection: bootstrap("tcp") and the encrypted destination, flushed.
pub(super) async fn open<S: AsyncRead + AsyncWrite + Unpin>(
    inner: S,
    material: Arc<Material>,
    destination: &Address,
) -> io::Result<HeySocksStream<S>> {
    let (head, enc) = {
        let mut rng = rand::rng();
        let (mut head, mut enc) = bootstrap(&material, Net::Tcp, &mut |buf| rng.fill_bytes(buf))?;
        let start = head.len();
        SOCKS.write(destination, &mut head)?;
        if let Some(addr) = head.get_mut(start..) {
            enc.encrypt_packet(addr);
        }
        (head, enc)
    };
    let server = XhttpHead {
        material,
        reader: BootstrapReader::new(),
    };
    CtrStream::open(inner, head, enc, server).await
}

impl<S: AsyncWrite + Unpin, H> CtrStream<S, H> {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some(rest) = self.out.get(self.sent..).filter(|rest| !rest.is_empty()) {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, rest))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += n;
        }
        self.out.clear();
        self.sent = 0;
        Poll::Ready(Ok(()))
    }
}

fn decrypt<H: ServerHead>(dec: &mut Cipher, data: &mut [u8]) -> io::Result<()> {
    if dec.decrypt_packet(data) {
        Ok(())
    } else {
        let protocol = H::STEP.split(':').next().unwrap_or_default();
        Err(io::Error::other(format!("{protocol}: decrypt failed")))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin, H: ServerHead> AsyncRead for CtrStream<S, H> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if let Some(dec) = this.dec.as_mut() {
                if !this.input.is_empty() {
                    let take = this.input.len().min(buf.remaining());
                    let out = buf.initialize_unfilled_to(take);
                    out.copy_from_slice(this.input.get(..take).unwrap_or_default());
                    this.input.advance(take);
                    decrypt::<H>(dec, out)?;
                    buf.advance(take);
                    return Poll::Ready(Ok(()));
                }
                let before = buf.filled().len();
                ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
                if let Some(fresh) = buf.filled_mut().get_mut(before..) {
                    decrypt::<H>(dec, fresh)?;
                }
                return Poll::Ready(Ok(()));
            }
            this.input.reserve(buf.remaining());
            let n = match ready!(tokio_util::io::poll_read_buf(
                Pin::new(&mut this.inner),
                cx,
                &mut this.input
            )) {
                Ok(n) => n,
                Err(err) => {
                    return Poll::Ready(Err(io::Error::new(
                        err.kind(),
                        format!("{}: {err}", H::STEP),
                    )));
                }
            };
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("{}: unexpected end of file", H::STEP),
                )));
            }
            this.dec = this.server.feed(&mut this.input)?;
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin, H: ServerHead> AsyncWrite for CtrStream<S, H> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        this.out.extend_from_slice(data);
        this.enc.encrypt_packet(&mut this.out);
        if let Poll::Ready(Err(err)) = this.poll_drain(cx) {
            return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<S: Stream, H: ServerHead> Stream for CtrStream<S, H> {
    concord_common::stream_policy!(inner;
        forward: peer_addr;
        default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, tcp,
            direct, into_split, into_tcp, needs_handshake);
}
