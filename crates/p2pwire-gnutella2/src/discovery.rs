//! `DIS` — the bare discovery datagram.
//!
//! Sources: `CDiscoveryServices::...` sends it (`DiscoveryServices.cpp:985`), and
//! `CG2Packet::OnDiscovery` (`G2Packet.cpp:1280`) answers it.
//!
//! The request carries nothing at all: it is a datagram to a broadcast or a cached
//! address asking only "who is out there", and the responder's identity comes back in
//! the `KHL` it builds in reply — with `/YOURIP` set to the address the request appeared
//! to come from.
//!
//! `G2Packet.h` also declares `DISCA`, `DISCH`, `DISCL` and `DISCR`. **Nothing in the
//! public trunk constructs or parses any of them** — `grep -rn 'G2_PACKET_DISCOVERY_ANS'`
//! over Shareaza's sources finds the declaration and no use. They are not implemented
//! here, because a body cannot be derived from a name.

use crate::Packet;

/// A `DIS` request. It has no fields, which is the whole of its definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Discovery;

impl Discovery {
    /// Encode as a `/DIS` packet.
    pub fn to_packet(self) -> Packet {
        Packet::new("DIS")
    }
}
