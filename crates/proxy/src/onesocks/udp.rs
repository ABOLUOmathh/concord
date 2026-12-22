//! Native UDP for `onesocks` nodes: each datagram carries its own header and address.

use std::io;
use std::sync::Arc;

use concord_common::{Address, PacketBuf};
use rand::Rng;

use super::wire::{Key, Padding, head, open_datagram};
use crate::addr_codec::SOCKS;
use crate::dgram::{Encoder, Opener};

/// Front room for the largest header (2 + 255 padding + 16 verify + 1 + 16 IV) and the
/// largest SOCKS address (a domain: type, length, 255 bytes, port).
pub(super) const HEADROOM: usize = 2 + 255 + 16 + 1 + 16 + 259;

fn err(message: &str) -> io::Error {
    io::Error::other(format!("onesocks: {message}"))
}

/// Native datagrams: header ‖ AES-CTR(SOCKS address ‖ payload), either way.
pub(super) struct OneSocksUdp {
    key: Arc<Key>,
    padding: Padding,
}

impl OneSocksUdp {
    pub(super) fn new(key: Arc<Key>, padding: Padding) -> Self {
        OneSocksUdp { key, padding }
    }
}

impl Encoder for OneSocksUdp {
    fn headroom(&self) -> usize {
        HEADROOM
    }

    fn encode(&self, pkt: &mut PacketBuf, dst: &Address) -> io::Result<()> {
        let mut rng = rand::rng();
        let pad = self.padding.pick(&mut rng);
        let (head, mut enc) = head(&self.key, pad, &mut |buf| rng.fill_bytes(buf))?;
        let mut addr = Vec::with_capacity(19);
        SOCKS.write(dst, &mut addr)?;
        pkt.prepend(addr.len()).copy_from_slice(&addr);
        enc.encrypt_packet(pkt.as_mut_slice());
        pkt.prepend(head.len()).copy_from_slice(&head);
        Ok(())
    }
}

impl Opener for OneSocksUdp {
    fn open(&self, pkt: &mut PacketBuf) -> io::Result<Address> {
        let at = open_datagram(&self.key, pkt.as_mut_slice())?;
        let parsed = pkt.as_slice().get(at..).map(|plain| SOCKS.parse(plain));
        let Some(Ok(Some((src, used)))) = parsed else {
            return Err(err("failed to parse native UDP source address"));
        };
        if matches!(src, Address::Domain(..)) {
            return Err(err("unsupported native UDP source address type 0x3"));
        }
        pkt.consume(at + used);
        Ok(src)
    }
}
