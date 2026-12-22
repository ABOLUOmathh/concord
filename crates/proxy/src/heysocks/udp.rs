//! UDP for `xhttp` nodes: native datagrams, one bootstrap each, and the UoT version map.

use std::io;
use std::sync::Arc;

use concord_common::{Address, PacketBuf};
use rand::Rng;

use super::frame::{FAKE_PREFIX, IDENTITY_LEN, IV_LEN, bootstrap, unpack};
use super::material::{Material, Net};
use crate::dgram::{Encoder, Opener};

/// Front room for the largest bootstrap: fake prefix, identity, a session blob of its
/// length byte and at most 255 bytes, the IV length byte, and the IV.
pub(super) const HEADROOM: usize = FAKE_PREFIX + IDENTITY_LEN + 256 + 1 + IV_LEN;

/// Anything but 1 is current UoT, as in sing's `RequestDestination`.
pub(crate) fn uot_version(raw: u8) -> u8 {
    if raw == 1 { 1 } else { 2 }
}

/// Native datagrams: the protocol carries no address, so replies come from the flow's hint.
pub(super) struct HeySocksUdp {
    material: Arc<Material>,
    from: Address,
}

impl HeySocksUdp {
    pub(super) fn new(material: Arc<Material>, from: Address) -> Self {
        HeySocksUdp { material, from }
    }
}

impl Encoder for HeySocksUdp {
    fn headroom(&self) -> usize {
        HEADROOM
    }

    fn encode(&self, pkt: &mut PacketBuf, _dst: &Address) -> io::Result<()> {
        let mut rng = rand::rng();
        let (head, mut enc) = bootstrap(&self.material, Net::Udp, &mut |buf| rng.fill_bytes(buf))?;
        enc.encrypt_packet(pkt.as_mut_slice());
        pkt.prepend(head.len()).copy_from_slice(&head);
        Ok(())
    }
}

impl Opener for HeySocksUdp {
    fn open(&self, pkt: &mut PacketBuf) -> io::Result<Address> {
        let plain = unpack(&self.material, pkt.as_slice())?;
        pkt.clear();
        pkt.extend_from_slice(&plain);
        Ok(self.from.clone())
    }
}
