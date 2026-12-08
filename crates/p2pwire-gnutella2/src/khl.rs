//! `KHL` — the known-hub list.
//!
//! Sources: `CG2Neighbour::CreateKHLPacket` (`G2Neighbour.cpp:749`) for the write
//! form and `CG2Neighbour::ParseKHLPacket` (`:847`) for the read form, with names
//! from `G2Packet.h`.
//!
//! ## Two address forms
//!
//! Shareaza itself writes the address as **raw tail bytes** at the end of the hub
//! body: `WriteLongLE(addr)`, `WriteShortBE(port)`, and for a cached hub also
//! `WriteLongBE(seen)`. Other implementations send an explicit `/NA` child with the
//! same six bytes. `ParseKHLPacket` handles both, and so does this module:
//!
//! * an `/NA` child, when present, supplies the address;
//! * otherwise the address is the last six bytes of the body for a `/NH` and the
//!   last ten for a `/CH`, with the port big-endian and the address bytes already
//!   in octet order.
//!
//! The address is read from the **end** of the body rather than from the cursor
//! left by the child loop, because Shareaza's own writer declares the `/V` child's
//! length as 4 and then writes five bytes (the code plus a NUL). A reader that
//! trusted that length would start the address one byte early. `ParseKHLPacket`
//! survives because it recomputes what remains against the hub's own length.
//!
//! ## Where the timestamp lives
//!
//! A `/CH` carries `Seen()` as the last four bytes of its ten-byte tail; a `/NH`
//! has no room for one, which is why `ParseKHLPacket` only reads `tSeen` when the
//! remaining length is at least ten. A `/TS` child is also accepted, because the
//! foreign form has no raw tail at all.

use crate::{G2Error, Packet};

/// The longest vendor code another peer will read: `ReadString( 4 )`.
pub const VENDOR_MAX: usize = 4;

/// One hub in a `/KHL` list.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Hub {
    /// `true` for `/NH` (a hub the sender is connected to), `false` for `/CH`.
    pub neighbour: bool,
    /// The IPv4 address in octet order.
    pub addr: [u8; 4],
    /// The hub's port.
    pub port: u16,
    /// `/HS`'s first field: how many leaves are attached.
    pub leafs: Option<u16>,
    /// `/HS`'s second field, present only when the child is at least four bytes.
    pub leaf_limit: Option<u16>,
    /// `/V`, at most four characters.
    pub vendor: Option<String>,
    /// `/QK`, the cached query key.
    pub key: Option<u32>,
    /// When the sender last saw this hub, as a Unix timestamp.
    pub seen: Option<u32>,
}

/// A `/KHL` packet: the hubs a peer currently knows about.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Khl {
    /// The hubs, in wire order.
    pub hubs: Vec<Hub>,
    /// `/TS` at the root, the sender's clock, used by Shareaza to adjust `seen`.
    pub timestamp: Option<u32>,
    /// `/YOURIP`, the address the receiver's datagram appeared to come from.
    ///
    /// `OnDiscovery` appends this to the answer, which is the only way a firewalled peer
    /// learns what the network sees it as.
    pub your_ip: Option<[u8; 4]>,
}

impl Khl {
    /// Decode a `/KHL` packet.
    pub fn from_packet(packet: &Packet) -> Result<Khl, G2Error> {
        if packet.name != b"KHL" {
            return Err(G2Error::BadName(
                String::from_utf8_lossy(&packet.name).into_owned(),
            ));
        }
        let mut out = Khl::default();
        for child in &packet.children {
            match child.name.as_slice() {
                b"NH" | b"CH" => {
                    if let Some(hub) = hub_from_packet(child, child.name == b"NH")? {
                        out.hubs.push(hub);
                    }
                }
                b"YOURIP" if child.payload.len() >= 4 => {
                    let mut ip = [0u8; 4];
                    ip.copy_from_slice(&child.payload[..4]);
                    out.your_ip = Some(ip);
                }
                b"TS" if child.payload.len() >= 4 => {
                    out.timestamp =
                        Some(u32::from_be_bytes(child.payload[..4].try_into().unwrap()));
                }
                _ => {}
            }
        }
        Ok(out)
    }

    /// Encode as a `/KHL` packet.
    pub fn to_packet(&self) -> Result<Packet, G2Error> {
        let mut p = Packet::new("KHL");
        for hub in &self.hubs {
            if let Some(v) = &hub.vendor {
                if v.len() > VENDOR_MAX {
                    return Err(G2Error::BadVendor(v.clone()));
                }
            }
            let mut node = Packet::new(if hub.neighbour { "NH" } else { "CH" });
            if hub.leafs.is_some() || hub.leaf_limit.is_some() {
                let mut hs = hub.leafs.unwrap_or(0).to_be_bytes().to_vec();
                if let Some(l) = hub.leaf_limit {
                    hs.extend_from_slice(&l.to_be_bytes());
                }
                node = node.child(Packet::with_payload("HS", hs));
            }
            if let Some(v) = &hub.vendor {
                // Declared length equal to what is written: four bytes, no NUL. This
                // is deliberate — Shareaza's own writer declares four and writes five.
                let mut vb = v.as_bytes().to_vec();
                vb.resize(VENDOR_MAX, 0);
                node = node.child(Packet::with_payload("V", vb));
            }
            if let Some(k) = hub.key {
                node = node.child(Packet::with_payload("QK", k.to_be_bytes().to_vec()));
            }
            // The raw tail, which `Packet::encode` separates from the children with a
            // single zero byte.
            let mut tail = hub.addr.to_vec();
            tail.extend_from_slice(&hub.port.to_be_bytes());
            if !hub.neighbour {
                tail.extend_from_slice(&hub.seen.unwrap_or(0).to_be_bytes());
            }
            node.payload = tail;
            p = p.child(node);
        }
        if let Some(ip) = self.your_ip {
            p = p.child(Packet::with_payload("YOURIP", ip.to_vec()));
        }
        if let Some(ts) = self.timestamp {
            p = p.child(Packet::with_payload("TS", ts.to_be_bytes().to_vec()));
        }
        Ok(p)
    }
}

/// Decode one `/NH` or `/CH` body.
///
/// Returns `Ok(None)` for a body with nowhere to put an address — a hub with no
/// tail and no `/NA` cannot be contacted, and `ParseKHLPacket` drops it too because
/// the port stays zero.
fn hub_from_packet(hub_packet: &Packet, neighbour: bool) -> Result<Option<Hub>, G2Error> {
    // The outer parser already split this hub into its children and its tail: a
    // compound packet's `children` hold the /HS, /V, /QK, /NA and /TS nodes and its
    // `payload` holds whatever followed the child-stream terminator — for Shareaza's
    // own form, the raw address. Nothing has to be re-parsed here.

    let mut hub = Hub {
        neighbour,
        ..Hub::default()
    };
    let mut na: Option<([u8; 4], u16)> = None;
    let mut ts: Option<u32> = None;

    for child in &hub_packet.children {
        match child.name.as_slice() {
            b"NA" if child.payload.len() >= 6 => {
                let mut a = [0u8; 4];
                a.copy_from_slice(&child.payload[..4]);
                na = Some((
                    a,
                    u16::from_be_bytes(child.payload[4..6].try_into().unwrap()),
                ));
            }
            b"HS" if child.payload.len() >= 2 => {
                hub.leafs = Some(u16::from_be_bytes(child.payload[..2].try_into().unwrap()));
                if child.payload.len() >= 4 {
                    hub.leaf_limit =
                        Some(u16::from_be_bytes(child.payload[2..4].try_into().unwrap()));
                }
            }
            b"V" if !child.payload.is_empty() => {
                let end = child
                    .payload
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(child.payload.len());
                hub.vendor = Some(String::from_utf8_lossy(&child.payload[..end]).into_owned());
            }
            b"QK" if child.payload.len() >= 4 => {
                hub.key = Some(u32::from_be_bytes(child.payload[..4].try_into().unwrap()));
            }
            b"TS" if child.payload.len() >= 4 => {
                ts = Some(u32::from_be_bytes(child.payload[..4].try_into().unwrap()));
            }
            _ => {}
        }
    }

    let tail = &hub_packet.payload;
    match na {
        Some((addr, port)) => {
            hub.addr = addr;
            hub.port = port;
            hub.seen = ts.or_else(|| {
                if tail.len() == 4 {
                    Some(u32::from_be_bytes(tail[..4].try_into().unwrap()))
                } else {
                    None
                }
            });
        }
        None => {
            // A /NH tail is six bytes; a /CH tail is ten, the extra four a timestamp.
            let need = if neighbour { 6 } else { 10 };
            if tail.len() < need {
                return Ok(None);
            }
            // From the end, so a hub body that carries extra bytes after an unknown
            // child still yields the address it ends with.
            let t = &tail[tail.len() - need..];
            hub.addr = [t[0], t[1], t[2], t[3]];
            hub.port = u16::from_be_bytes([t[4], t[5]]);
            hub.seen = if need == 10 {
                Some(u32::from_be_bytes(t[6..10].try_into().unwrap()))
            } else {
                ts
            };
        }
    }

    if hub.port == 0 && hub.addr == [0, 0, 0, 0] {
        return Ok(None);
    }
    Ok(Some(hub))
}
