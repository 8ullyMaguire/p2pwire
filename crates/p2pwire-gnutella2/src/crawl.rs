//! `CRAWL` — Shareaza's census of its own neighbourhood.
//!
//! Sources: `CCrawlSession::SendCrawl` (`CrawlSession.cpp:94`) writes the request,
//! `CG2Packet::OnCrawlRequest` (`G2Packet.cpp:1102`) writes the answer, and
//! `CCrawlNode::OnNode` (`CrawlSession.cpp:259`) reads it back.
//!
//! The request is a compound of empty markers naming what the asker wants; a marker
//! that is absent is a thing not wanted. The answer is the asker's own node as
//! `/SELF`, then one child per neighbour — `/NH` for a hub, `/NL` for a leaf — each
//! holding the same children a `/SELF` does.

use crate::{G2Error, Packet};

/// A packed position: latitude in the high half, longitude in the low half, each
/// scaled over its range by 65535.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Gps {
    /// The four bytes as transmitted, big-endian.
    pub packed: u32,
}

impl Gps {
    /// Pack degrees into the wire form.
    ///
    /// The inverse of the reader in `CCrawlNode::OnNode`: `lat = hi / 65535 * 180 - 90`
    /// and `lon = lo / 65535 * 360 - 180`.
    pub fn from_degrees(lat: f32, lon: f32) -> Gps {
        let hi = ((lat + 90.0) / 180.0 * 65535.0).round().clamp(0.0, 65535.0) as u32;
        let lo = ((lon + 180.0) / 360.0 * 65535.0).round().clamp(0.0, 65535.0) as u32;
        Gps {
            packed: (hi << 16) | lo,
        }
    }

    /// Latitude in degrees.
    pub fn latitude(self) -> f32 {
        (self.packed >> 16) as f32 / 65535.0 * 180.0 - 90.0
    }

    /// Longitude in degrees.
    pub fn longitude(self) -> f32 {
        (self.packed & 0xffff) as f32 / 65535.0 * 360.0 - 180.0
    }
}

/// One node in a crawl: the asker itself, or one of its neighbours.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CrawlNode {
    /// The address, in octet order.
    pub addr: [u8; 4],
    /// The port.
    pub port: u16,
    /// Whether the node is a hub.
    pub is_hub: bool,
    /// `/HS`, how many leaves it claims, if it is a hub.
    pub leafs: Option<u16>,
    /// `/NAME`, its nick.
    pub nick: Option<String>,
    /// `/GPS`, where it claims to be.
    pub gps: Option<Gps>,
}

impl CrawlNode {
    /// Render as a child called `name`.
    pub fn to_child(&self, name: &str) -> Packet {
        let mut p = Packet::new(name);
        let mut na = self.addr.to_vec();
        na.extend_from_slice(&self.port.to_be_bytes());
        p = p.child(Packet::with_payload("NA", na));
        if let Some(l) = self.leafs {
            p = p.child(Packet::with_payload("HS", l.to_be_bytes().to_vec()));
        }
        if let Some(n) = &self.nick {
            p = p.child(Packet::with_payload("NAME", n.as_bytes().to_vec()));
        }
        p = p.child(Packet::with_payload(
            if self.is_hub { "HUB" } else { "LEAF" },
            Vec::new(),
        ));
        if let Some(g) = self.gps {
            p = p.child(Packet::with_payload("GPS", g.packed.to_be_bytes().to_vec()));
        }
        p
    }

    /// Read one node child. `None` when it carries no usable address.
    ///
    /// `OnNode` parses every child in turn and then discards the node outright if the
    /// address was never set — an addressless crawl entry is not a node, it is noise.
    pub fn from_child(packet: &Packet, is_hub_from_name: Option<bool>) -> Option<CrawlNode> {
        let mut node = CrawlNode::default();
        let mut have_address = false;
        for child in &packet.children {
            match child.name.as_slice() {
                b"NA" if child.payload.len() >= 6 => {
                    node.addr.copy_from_slice(&child.payload[..4]);
                    node.port = u16::from_be_bytes(child.payload[4..6].try_into().unwrap());
                    have_address = true;
                }
                b"HS" if child.payload.len() >= 2 => {
                    node.leafs = Some(u16::from_be_bytes(child.payload[..2].try_into().unwrap()));
                }
                b"NAME" if !child.payload.is_empty() => {
                    node.nick = Some(String::from_utf8_lossy(&child.payload).into_owned());
                }
                b"GPS" if child.payload.len() >= 4 => {
                    node.gps = Some(Gps {
                        packed: u32::from_be_bytes(child.payload[..4].try_into().unwrap()),
                    });
                }
                b"HUB" => node.is_hub = true,
                b"LEAF" => node.is_hub = false,
                _ => {}
            }
        }
        if let Some(hub) = is_hub_from_name {
            node.is_hub = hub;
        }
        if !have_address || node.port == 0 {
            return None;
        }
        Some(node)
    }
}

/// A `CRAWLR`: which parts of the census to ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CrawlRequest {
    /// Ask for the neighbours' leaves as well as hubs.
    pub leaves: bool,
    /// Ask for nicks.
    pub names: bool,
    /// Ask for positions.
    pub gps: bool,
    /// Ask for the extension set later revisions defined.
    pub ext: bool,
}

impl CrawlRequest {
    /// Encode as a `/CRAWLR` packet: one empty child per thing wanted.
    pub fn to_packet(self) -> Packet {
        let mut p = Packet::new("CRAWLR");
        for (want, name) in [
            (self.leaves, "RLEAF"),
            (self.names, "RNAME"),
            (self.gps, "RGPS"),
            (self.ext, "REXT"),
        ] {
            if want {
                p = p.child(Packet::with_payload(name, Vec::new()));
            }
        }
        p
    }

    /// Decode a `/CRAWLR`. A marker that is present asks for that thing, whatever its
    /// length — `OnCrawlRequest` sets the flag on the type alone.
    pub fn from_packet(packet: &Packet) -> Result<CrawlRequest, G2Error> {
        let mut req = CrawlRequest::default();
        for child in &packet.children {
            match child.name.as_slice() {
                b"RLEAF" => req.leaves = true,
                b"RNAME" => req.names = true,
                b"RGPS" => req.gps = true,
                b"REXT" => req.ext = true,
                _ => {}
            }
        }
        Ok(req)
    }
}

/// The kind of a crawl child, as its name states it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrawlKind {
    /// `/SELF`, the node answering.
    This,
    /// `/NH`, a neighbour that is a hub.
    Hub,
    /// `/NL`, a neighbour that is a leaf.
    Leaf,
}

/// A `CRAWLA`: one node and its neighbours.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CrawlAnswer {
    /// `/SELF`, the answering node.
    pub this_node: CrawlNode,
    /// One entry per neighbour.
    pub nodes: Vec<CrawlNode>,
}

impl CrawlAnswer {
    /// How the answer describes one of its children.
    pub fn kind_of(child: &Packet) -> Option<CrawlKind> {
        match child.name.as_slice() {
            b"SELF" => Some(CrawlKind::This),
            b"NH" => Some(CrawlKind::Hub),
            b"NL" => Some(CrawlKind::Leaf),
            _ => None,
        }
    }

    /// Encode as a `/CRAWLA` packet.
    pub fn to_packet(&self) -> Packet {
        let mut p = Packet::new("CRAWLA").child(self.this_node.to_child("SELF"));
        for node in &self.nodes {
            p = p.child(node.to_child(if node.is_hub { "NH" } else { "NL" }));
        }
        p
    }

    /// Decode a `/CRAWLA`.
    ///
    /// `/SELF` is the answering node; `/NH` and `/NL` are read with their kind taken
    /// from the child name rather than from a `/HUB` marker, because the name is what
    /// the sender chose and the marker is what the address tells you anyway.
    pub fn from_packet(packet: &Packet) -> Result<CrawlAnswer, G2Error> {
        let mut answer = CrawlAnswer::default();
        for child in &packet.children {
            match CrawlAnswer::kind_of(child) {
                Some(CrawlKind::This) => {
                    answer.this_node =
                        CrawlNode::from_child(child, None).unwrap_or_default();
                }
                Some(CrawlKind::Hub) => {
                    if let Some(n) = CrawlNode::from_child(child, Some(true)) {
                        answer.nodes.push(n);
                    }
                }
                Some(CrawlKind::Leaf) => {
                    if let Some(n) = CrawlNode::from_child(child, Some(false)) {
                        answer.nodes.push(n);
                    }
                }
                None => {}
            }
        }
        Ok(answer)
    }
}
