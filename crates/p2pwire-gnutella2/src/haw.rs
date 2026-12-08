//! `HAW` — the hub advertisement walker.
//!
//! Sources: `CG2Neighbour::SendHAW` (`G2Neighbour.cpp:1006`) writes an
//! advertisement, `CG2Neighbour::OnHAW` (`:1053`) receives and relays one.
//!
//! The advertisement is: an `/NA` child with the advertiser's address, a `/HS` child
//! with its leaf count, a `/V` child with its vendor code, and then **eighteen
//! payload bytes** — a TTL, a hop count, and the origin's sixteen-byte GUID.
//!
//! The layout follows from the forwarding rule. A hub that receives the packet
//! writes `pPtr[0] = nTTL - 1; pPtr[1] = nHops + 1;` straight into the buffer it
//! received and passes it on, so the two counters must be fixed payload bytes that
//! any hop can rewrite in place, and the GUID — the identity that stops the walk
//! going in circles — must be as immutable as the address.

use crate::khl::VENDOR_MAX;
use crate::{G2Error, Packet};

/// A hub advertisement: one hub telling the network where it is.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Haw {
    /// The advertised host, in octet order.
    pub addr: [u8; 4],
    /// The advertised port.
    pub port: u16,
    /// `/HS`, how many leaves the advertiser has.
    pub leafs: Option<u16>,
    /// `/V`, the vendor code, at most four characters.
    pub vendor: Option<String>,
    /// How many more hops the advertisement may take.
    pub ttl: u8,
    /// How many hops it has already taken.
    pub hops: u8,
    /// The advertising hub's GUID.
    pub guid: [u8; 16],
}

impl Haw {
    /// Decode a `/HAW` packet.
    pub fn from_packet(packet: &Packet) -> Result<Haw, G2Error> {
        if packet.name != b"HAW" {
            return Err(G2Error::BadName(
                String::from_utf8_lossy(&packet.name).into_owned(),
            ));
        }
        let mut haw = Haw::default();
        let mut have_address = false;

        for child in &packet.children {
            match child.name.as_slice() {
                b"NA" if child.payload.len() >= 6 => {
                    haw.addr.copy_from_slice(&child.payload[..4]);
                    haw.port = u16::from_be_bytes(child.payload[4..6].try_into().unwrap());
                    have_address = true;
                }
                b"HS" if child.payload.len() >= 2 => {
                    haw.leafs = Some(u16::from_be_bytes(child.payload[..2].try_into().unwrap()));
                }
                b"V" if !child.payload.is_empty() => {
                    let end = child
                        .payload
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(child.payload.len());
                    haw.vendor = Some(String::from_utf8_lossy(&child.payload[..end]).into_owned());
                }
                _ => {}
            }
        }

        // `if ( pPacket->GetRemaining() < 2 + 16 ) return TRUE;`
        if packet.payload.len() < 18 {
            return Err(G2Error::BodyTooShort {
                what: "HAW",
                want: 18,
                got: packet.payload.len(),
            });
        }
        haw.ttl = packet.payload[0];
        haw.hops = packet.payload[1];
        haw.guid.copy_from_slice(&packet.payload[2..18]);

        // `if ( ! nPort || IsFirewalledAddress || IsReserved || IsDenied ) return TRUE;`
        // The address checks need the network's own view; the port check does not.
        if !have_address || haw.port == 0 {
            return Err(G2Error::HawWithoutAddress);
        }
        Ok(haw)
    }

    /// Encode as a `/HAW` packet.
    pub fn to_packet(&self) -> Result<Packet, G2Error> {
        if let Some(v) = &self.vendor {
            if v.len() > VENDOR_MAX {
                return Err(G2Error::BadVendor(v.clone()));
            }
        }
        let mut p = Packet::new("HAW");
        let mut na = self.addr.to_vec();
        na.extend_from_slice(&self.port.to_be_bytes());
        p = p.child(Packet::with_payload("NA", na));
        if let Some(l) = self.leafs {
            p = p.child(Packet::with_payload("HS", l.to_be_bytes().to_vec()));
        }
        if let Some(v) = &self.vendor {
            // Four bytes, matching the declared length. Shareaza declares four and
            // writes five because WriteString appends a NUL; the receiver reads at
            // most four, so the padding byte is invisible either way.
            let mut vb = v.as_bytes().to_vec();
            vb.resize(VENDOR_MAX, 0);
            p = p.child(Packet::with_payload("V", vb));
        }
        let mut payload = vec![self.ttl, self.hops];
        payload.extend_from_slice(&self.guid);
        p.payload = payload;
        Ok(p)
    }

    /// What a hub does with this advertisement: forward it one hop further.
    ///
    /// `OnHAW` relays when `nTTL > 0 && nHops < 255`, decrementing the TTL and
    /// incrementing the hop count. Both bounds matter: a TTL of zero ends the walk,
    /// and the hop count stops at 255 so it cannot wrap to zero and re-advertise.
    pub fn relay(&self) -> Option<Haw> {
        if self.ttl == 0 || self.hops == 255 {
            return None;
        }
        Some(Haw {
            ttl: self.ttl - 1,
            hops: self.hops + 1,
            ..self.clone()
        })
    }
}
