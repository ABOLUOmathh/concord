use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::SystemTime;

use bytes::{Buf, BytesMut};
use concord_common::{Address, Stream};
use rand::RngExt;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::frame::{
    MAX_PAYLOAD, Reader, Session, TAG_LEN, first_flight, first_take, padding_len, seal_chunk,
};
use super::key::BlackstoneKey;
use crate::addr_codec::SOCKS;
use crate::ctx::Clock;

const READ_CHUNK: usize = MAX_PAYLOAD + TAG_LEN;

/// A BLACKSTONE SS2022 client stream: the request header rides the first write.
pub(crate) struct BlackstoneStream<S> {
    inner: S,
    key: Arc<BlackstoneKey>,
    target: Address,
    clock: Clock,
    writer: Option<Session>,
    reader: Option<Reader>,
    out: Vec<u8>,
    sent: usize,
    /// A read sent the first flight, which it must flush before waiting on the reply.
    flush: bool,
    input: BytesMut,
    plain: BytesMut,
}

impl<S> BlackstoneStream<S> {
    pub(crate) fn new(inner: S, key: Arc<BlackstoneKey>, target: Address, clock: Clock) -> Self {
        BlackstoneStream {
            inner,
            key,
            target,
            clock,
            writer: None,
            reader: None,
            out: Vec::new(),
            sent: 0,
            flush: false,
            input: BytesMut::new(),
            plain: BytesMut::new(),
        }
    }

    /// Queues the first flight with as much of `data` as it carries, and returns that much.
    fn start(&mut self, data: &[u8]) -> io::Result<usize> {
        let take = first_take(SOCKS.len(&self.target), data.len());
        let salt: [u8; 16] = rand::rng().random();
        let now = (self.clock)()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        let payload = data.get(..take).unwrap_or_default();
        let (flight, writer) = first_flight(
            &self.key,
            salt,
            now,
            &self.target,
            payload,
            padding_len(take),
        )?;
        self.out.extend_from_slice(&flight);
        self.writer = Some(writer);
        self.reader = Some(Reader::new(self.key.master, salt));
        Ok(take)
    }
}

impl<S: AsyncWrite + Unpin> BlackstoneStream<S> {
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

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for BlackstoneStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.writer.is_none() {
            this.start(&[])?;
            this.flush = true;
        }
        if this.flush {
            ready!(this.poll_drain(cx))?;
            ready!(Pin::new(&mut this.inner).poll_flush(cx))?;
            this.flush = false;
        }
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !this.plain.is_empty() {
                let take = this.plain.len().min(buf.remaining());
                buf.put_slice(this.plain.get(..take).unwrap_or_default());
                this.plain.advance(take);
                return Poll::Ready(Ok(()));
            }
            let Some(reader) = this.reader.as_mut() else {
                return Poll::Ready(Err(io::Error::other(
                    "ss2022 BLACKSTONE: no request was sent",
                )));
            };
            reader.open(&mut this.input, &mut this.plain)?;
            if !this.plain.is_empty() {
                continue;
            }
            this.input.reserve(READ_CHUNK);
            let n = ready!(tokio_util::io::poll_read_buf(
                Pin::new(&mut this.inner),
                cx,
                &mut this.input
            ))?;
            if n == 0 {
                return Poll::Ready(if reader.at_boundary(&this.input) {
                    Ok(())
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                });
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for BlackstoneStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        let taken = if this.writer.is_none() {
            this.start(data)?
        } else if data.is_empty() {
            return Poll::Ready(Ok(0));
        } else {
            let take = data.len().min(MAX_PAYLOAD);
            let chunk = data.get(..take).unwrap_or_default();
            if let Some(writer) = this.writer.as_mut() {
                seal_chunk(writer, &mut this.out, chunk)?;
            }
            take
        };
        if let Poll::Ready(Err(err)) = this.poll_drain(cx) {
            return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(taken))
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

impl<S: Stream> Stream for BlackstoneStream<S> {
    concord_common::stream_policy!(inner;
        forward: peer_addr;
        own: needs_handshake;
        default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, tcp,
            direct, into_split, into_tcp);

    fn needs_handshake(&self) -> bool {
        self.writer.is_none()
    }
}
