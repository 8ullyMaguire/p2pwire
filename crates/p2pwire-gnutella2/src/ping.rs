//! `PI` and `PO` — the neighbourhood liveness probe.
//!
//! Sources: `CG2Neighbour::OnPing` (`G2Neighbour.cpp:428`) reads a ping and decides
//! what to answer; `::OnPong` (`:566`) reads the answer.
//!
//! Both packets are nearly bodiless, and that is the point: a ping is four bytes on the
//! wire and a pong is four back. The two optional children are what make them useful:
//! `/UDP` asks for the answer over UDP at a given address, and `/RELAY` says the packet
//! has already been relayed — a relayed ping is answered with a relayed pong, which is
//! how a firewalled peer learns that the datagram path worked.

use crate::{G2Error, Packet};

/// A `PI`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Ping {
    /// `/UDP`, the address to answer over UDP instead of the connection.
    pub udp: Option<([u8; 4], u16)>,
    /// `/RELAY`, present when the ping arrived through a relay.
    pub relay: bool,
}

impl Ping {
    /// Decode a `/PI`.
    ///
    /// `OnPing` reads `/UDP` only when it is at least six bytes and treats every other
    /// child as a marker, so a short `/UDP` is silence rather than an error.
    pub fn from_packet(packet: &Packet) -> Result<Ping, G2Error> {
        let mut ping = Ping::default();
        for child in &packet.children {
            match child.name.as_slice() {
                b"UDP" if child.payload.len() >= 6 => {
                    let mut addr = [0u8; 4];
                    addr.copy_from_slice(&child.payload[..4]);
                    ping.udp = Some((addr, u16::from_be_bytes(child.payload[4..6].try_into().unwrap())));
                }
                b"RELAY" => ping.relay = true,
                _ => {}
            }
        }
        Ok(ping)
    }

    /// Encode as a `/PI`.
    pub fn to_packet(self) -> Packet {
        let mut p = Packet::new("PI");
        if let Some((addr, port)) = self.udp {
            let mut body = addr.to_vec();
            body.extend_from_slice(&port.to_be_bytes());
            p = p.child(Packet::with_payload("UDP", body));
        }
        if self.relay {
            p = p.child(Packet::with_payload("RELAY", Vec::new()));
        }
        p
    }

    /// What this ping owes back.
    ///
    /// A direct ping is answered bare; a relayed one is answered with `/RELAY` so the
    /// original sender can tell its datagram reached a peer rather than a neighbour.
    pub fn reply(self) -> Pong {
        Pong {
            relay: self.relay,
        }
    }
}

/// A `PO`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Pong {
    /// `/RELAY`, present when the ping being answered had been relayed.
    pub relay: bool,
}

impl Pong {
    /// Decode a `/PO`. The packet carries nothing else that this crate reads.
    pub fn from_packet(packet: &Packet) -> Result<Pong, G2Error> {
        Ok(Pong {
            relay: packet.children.iter().any(|c| c.name == b"RELAY"),
        })
    }

    /// Encode as a `/PO`: four bytes bare, or a compound holding an empty `/RELAY`.
    pub fn to_packet(self) -> Packet {
        let mut p = Packet::new("PO");
        if self.relay {
            p = p.child(Packet::with_payload("RELAY", Vec::new()));
        }
        p
    }
}
