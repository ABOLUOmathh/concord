//! OneSocks: key material, header framing and padding, after mihomo
//! `transport/heysocks/onesocks`, and the outbound after `adapter/outbound/onesocks.go`.

#[cfg(test)]
mod tests;
#[allow(
    dead_code,
    reason = "the stream and datagram paths use this in later tasks"
)]
mod wire;

use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::BytesMut;
use concord_common::{
    Address, BoxStream, DialCx, Outbound, OutboundInfo, OutboundKind, PacketSession,
};
use concord_config::proxy::{OneSocksOpts, ProxyDef, TlsOpts};
use rand::Rng;
use shadowsocks::crypto::v1::Cipher;

use self::wire::{HeadReader, Key, Padding, head};
use crate::addr_codec::SOCKS;
use crate::ctx::{BuildCtx, BuildError};
use crate::heysocks::stream::{CtrStream, ServerHead};
use crate::link::simple_link;
use crate::node::Link;

impl ServerHead for HeadReader {
    const STEP: &'static str = "onesocks: read server header";

    fn feed(&mut self, input: &mut BytesMut) -> io::Result<Option<Cipher>> {
        HeadReader::feed(self, input)
    }
}

/// A `onesocks` node: AES-CTR over a plain TCP connection to the server.
struct OneSocks {
    info: OutboundInfo,
    link: Link,
    key: Arc<Key>,
    padding: Padding,
}

#[async_trait]
impl Outbound for OneSocks {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        let inner = self.link.open(cx).await?;
        let (head, enc) = {
            let mut rng = rand::rng();
            let pad = self.padding.pick(&mut rng);
            let (mut head, mut enc) = head(&self.key, pad, &mut |buf| rng.fill_bytes(buf))?;
            let start = head.len();
            SOCKS.write(dst, &mut head)?;
            if let Some(addr) = head.get_mut(start..) {
                enc.encrypt_packet(addr);
            }
            (head, enc)
        };
        let server = HeadReader::new(self.key.clone());
        let stream = CtrStream::open(inner, head, enc, server).await?;
        Ok(Box::new(stream))
    }

    async fn associate(
        &self,
        _cx: &DialCx<'_>,
        _hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "onesocks: udp not built yet",
        ))
    }
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &OneSocksOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    let at = format!("onesocks {}:{}", opts.server, opts.port);
    if opts.udp_over_tcp && opts.udp_over_tcp_version > 2 {
        return Err(BuildError::invalid(format!(
            "{at} unsupported udp-over-tcp-version {}",
            opts.udp_over_tcp_version
        )));
    }
    let padding = Padding::parse(&opts.padding_len)
        .map_err(|err| BuildError::invalid(format!("{at} parse padding-len: {err}")))?;
    let key = Key::new(&opts.cipher, &opts.password)
        .map_err(|err| BuildError::invalid(format!("{at} initialize cipher: {err}")))?;
    let link = simple_link(def, &opts.server, opts.port, &TlsOpts::default(), ctx)?;
    let info = link.egress.info(
        OutboundKind::OneSocks,
        &opts.server,
        opts.port,
        def.common.udp,
    );
    Ok(Arc::new(OneSocks {
        info,
        link,
        key: Arc::new(key),
        padding,
    }))
}
