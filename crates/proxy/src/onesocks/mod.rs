//! OneSocks: key material, header framing and padding, after mihomo
//! `transport/heysocks/onesocks`, and the outbound after `adapter/outbound/onesocks.go`.

#[cfg(test)]
mod tests;
mod udp;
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

use self::udp::OneSocksUdp;
use self::wire::{HeadReader, Key, Padding, head};
use crate::addr_codec::SOCKS;
use crate::ctx::{BuildCtx, BuildError};
use crate::dgram::UdpRelay;
use crate::heysocks::stream::{CtrStream, ServerHead};
use crate::heysocks::udp::uot_version;
use crate::link::simple_link;
use crate::node::Link;
use crate::uot;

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
    uot: bool,
    uot_version: u8,
}

impl OneSocks {
    /// A fresh header ‖ CTR(destination), with the encrypter that continues after it.
    fn start(&self, dst: &Address) -> io::Result<(Vec<u8>, Cipher)> {
        let mut rng = rand::rng();
        let pad = self.padding.pick(&mut rng);
        let (mut head, mut enc) = head(&self.key, pad, &mut |buf| rng.fill_bytes(buf))?;
        let start = head.len();
        SOCKS.write(dst, &mut head)?;
        if let Some(addr) = head.get_mut(start..) {
            enc.encrypt_packet(addr);
        }
        Ok((head, enc))
    }
}

#[async_trait]
impl Outbound for OneSocks {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        let inner = self.link.open(cx).await?;
        let (head, enc) = self.start(dst)?;
        let stream = CtrStream::open(inner, head, enc, HeadReader::new(self.key.clone())).await?;
        Ok(Box::new(stream))
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        if self.uot {
            let version = uot_version(self.uot_version);
            let inner = self.link.open(cx).await?;
            let (head, enc) = self.start(&uot::destination(version))?;
            let stream =
                CtrStream::open(inner, head, enc, HeadReader::new(self.key.clone())).await?;
            return uot::session(Box::new(stream), version, hint, self.link.tasks());
        }
        let server = self.link.server_socket(cx).await?;
        let codec = OneSocksUdp::new(self.key.clone(), self.padding.clone());
        let session = UdpRelay::open(&self.link.egress, cx, server, codec, None).await?;
        Ok(Arc::new(session))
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
        uot: opts.udp_over_tcp,
        uot_version: u8::try_from(opts.udp_over_tcp_version).unwrap_or(u8::MAX),
    }))
}
