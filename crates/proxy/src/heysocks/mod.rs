//! HeySocks `xhttp` xstream: key material and framing, after mihomo
//! `transport/heysocks/xhttp`.

mod frame;
mod material;
mod stream;
#[cfg(test)]
mod tests;

use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::{
    Address, BoxStream, DialCx, Outbound, OutboundInfo, OutboundKind, PacketSession,
};
use concord_config::proxy::{HeySocksXhttpOpts, ProxyDef, TlsOpts};

use self::material::Material;
use self::stream::HeySocksStream;
use crate::ctx::{BuildCtx, BuildError};
use crate::link::simple_link;
use crate::node::Link;

/// A `xhttp` node: xstream over a plain TCP connection to the server.
struct HeySocksXhttp {
    info: OutboundInfo,
    link: Link,
    material: Arc<Material>,
    #[allow(dead_code, reason = "UDP over TCP is wired in the UDP change")]
    uot: bool,
    #[allow(dead_code, reason = "UDP over TCP is wired in the UDP change")]
    uot_version: u8,
}

#[async_trait]
impl Outbound for HeySocksXhttp {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        let inner = self.link.open(cx).await?;
        let stream = HeySocksStream::open(inner, self.material.clone(), dst).await?;
        Ok(Box::new(stream))
    }

    async fn associate(
        &self,
        _cx: &DialCx<'_>,
        _hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        Err(io::Error::other(
            "heysocks xhttp: UDP is implemented in a later change",
        ))
    }
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &HeySocksXhttpOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    if !opts.h.is_empty() {
        return Err(BuildError::invalid(
            "heysocks xhttp: option h is not supported",
        ));
    }
    let material = Material::new(&opts.cipher, &opts.password, &opts.fake_net).map_err(|err| {
        BuildError::invalid(format!(
            "heysocks xhttp {}:{} initialize cipher: {err}",
            opts.server, opts.port
        ))
    })?;
    let link = simple_link(def, &opts.server, opts.port, &TlsOpts::default(), ctx)?;
    let info = link.egress.info(
        OutboundKind::HeySocksXhttp,
        &opts.server,
        opts.port,
        def.common.udp,
    );
    Ok(Arc::new(HeySocksXhttp {
        info,
        link,
        material: Arc::new(material),
        uot: opts.udp_over_tcp,
        uot_version: opts.udp_over_tcp_version,
    }))
}
