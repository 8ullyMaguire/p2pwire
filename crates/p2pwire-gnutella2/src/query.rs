//! `Q2` — the query body.
//!
//! Source: `CQuerySearch::ToG2Packet`, `trunk/shareaza/QuerySearch.cpp:303`, with
//! child names from `G2Packet.h`. The writer is the specification here: Shareaza
//! accepts several shapes on read, but it emits exactly one, and a crate that
//! emits a different one is a crate peers tolerate rather than expect.
//!
//! Two asymmetries in that function are reproduced deliberately:
//!
//! * The `/UDP` address is written little-endian and the port big-endian, because
//!   the source calls `WriteLongLE( sin_addr )` and then `WriteShortBE( htons(
//!   sin_port ) )`. The port is pre-swapped and then written big-endian, so it
//!   lands in network order; the address does not.
//! * The size restriction rounds the minimum **down** and the maximum **up** to a
//!   megabyte boundary, so a peer is never asked for a narrower range than the
//!   searcher meant.

use crate::hit::Hash;
use crate::{G2Error, Packet};

/// A `/UDP` endpoint: where a firewalled searcher can be reached, plus an optional
/// key that the responder echoes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpEndpoint {
    /// The IPv4 address in ordinary octet order, `[a, b, c, d]`.
    pub addr: [u8; 4],
    /// The UDP port, in host order.
    pub port: u16,
    /// The query key, when the searcher wants replies authenticated.
    pub key: Option<u32>,
}

/// A `Q2` query: what a peer is looking for.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Query {
    /// The file's digest, when the search is by hash. Shareaza writes the primary
    /// digest as one `/URN` and any others after it.
    pub hash: Option<Hash>,
    /// `/DN` keywords, written **only** when no digest is present.
    pub keywords: Option<String>,
    /// `/MD`, an XML metadata query.
    pub metadata: Option<String>,
    /// `/SZR` lower bound, included when non-zero or when `max_size` is set.
    pub min_size: Option<u64>,
    /// `/SZR` upper bound. `None` means "unknown", which the writer turns into
    /// `0xFFFFFFFF` in the eight-byte form.
    pub max_size: Option<u64>,
    /// Ask for `/URL` in the hits.
    pub want_url: bool,
    /// Ask for `/DN` in the hits.
    pub want_dn: bool,
    /// Ask for `/MD` in the hits.
    pub want_metadata: bool,
    /// Ask for `COM` in the hits.
    pub want_comments: bool,
    /// Ask for `PFS` in the hits.
    pub want_partial: bool,
    /// `/NAT`: the searcher is behind a firewall.
    pub firewall: bool,
    /// `/UDP`: where to send a UDP answer.
    pub udp: Option<UdpEndpoint>,
    /// `/QKY`: a query key when there is no `/UDP` endpoint, or in addition to one.
    pub query_key: Option<u32>,
    /// The final sixteen bytes: the query GUID, after a single zero separator.
    pub guid: [u8; 16],
}

impl Query {
    /// The `/I` body, or `None` when no flag is set.
    ///
    /// Each interested field name is written **with** its NUL, and the declared
    /// length is the sum including those NULs: 4 for the three-letter `URL` and
    /// `COM` and `PFS`, 3 for the two-letter `DN` and `MD`. The source warns that
    /// the trailing zero is required for compatibility, so this never trims it.
    pub fn interest(&self) -> Option<Vec<u8>> {
        let mut v = Vec::new();
        if self.want_url {
            v.extend_from_slice(b"URL\0");
        }
        if self.want_dn {
            v.extend_from_slice(b"DN\0");
        }
        if self.want_metadata {
            v.extend_from_slice(b"MD\0");
        }
        if self.want_comments {
            v.extend_from_slice(b"COM\0");
        }
        if self.want_partial {
            v.extend_from_slice(b"PFS\0");
        }
        if v.is_empty() {
            None
        } else {
            Some(v)
        }
    }

    /// Encode as a `Q2` packet, in `ToG2Packet`'s order.
    pub fn to_packet(&self) -> Result<Packet, G2Error> {
        // `if ( ! HasHash() && ! m_sG2Keywords.IsEmpty() )` guards the /DN child,
        // and there is nothing to search on without either.
        if self.hash.is_none() && self.keywords.as_ref().is_none_or(String::is_empty) {
            return Err(G2Error::QueryWithoutCriteria);
        }
        for s in [&self.keywords, &self.metadata].into_iter().flatten() {
            if s.contains('\0') {
                return Err(G2Error::BadName(s.clone()));
            }
        }

        let mut p = Packet::new("Q2");

        if let Some(udp) = &self.udp {
            // `WritePacket( UDP, nKey ? 10 : 6 )` then LE address, BE port.
            let mut body = udp.addr.to_vec();
            body.extend_from_slice(&udp.port.to_be_bytes());
            if let Some(k) = udp.key {
                body.extend_from_slice(&k.to_be_bytes());
            }
            p = p.child(Packet::with_payload("UDP", body));
        } else if let Some(k) = self.query_key {
            p = p.child(Packet::with_payload("QKY", k.to_be_bytes().to_vec()));
        }
        // Note the `else if`: a query with a UDP endpoint does not get a /QKY, and
        // the key rides inside /UDP instead.

        if let Some(h) = &self.hash {
            p = p.child(Packet::with_payload("URN", h.to_body()));
        }

        if self.hash.is_none() {
            if let Some(kw) = &self.keywords {
                if !kw.is_empty() {
                    p = p.child(Packet::with_payload("DN", kw.as_bytes().to_vec()));
                }
            }
        }

        if let Some(md) = &self.metadata {
            p = p.child(Packet::with_payload("MD", md.as_bytes().to_vec()));
        }

        if let Some(min) = self.min_size {
            let both_32 = min < 0xFFFF_FFFF
                && self.max_size.is_none_or(|m| m < 0xFFFF_FFFF);
            if both_32 {
                let lo = (min & 0xffff_ffff_fff0_0000) as u32;
                let hi = match self.max_size {
                    Some(m) => (m | 0x000f_ffff) as u32,
                    None => 0xFFFF_FFFF,
                };
                let mut body = lo.to_be_bytes().to_vec();
                body.extend_from_slice(&hi.to_be_bytes());
                p = p.child(Packet::with_payload("SZR", body));
            } else {
                let lo = min & 0xffff_ffff_fff0_0000;
                let hi = match self.max_size {
                    Some(m) => m | 0x000f_ffff,
                    None => 0xFFFF_FFFF,
                };
                let mut body = lo.to_be_bytes().to_vec();
                body.extend_from_slice(&hi.to_be_bytes());
                p = p.child(Packet::with_payload("SZR", body));
            }
        }

        if let Some(i) = self.interest() {
            p = p.child(Packet::with_payload("I", i));
        }

        if self.firewall {
            p = p.child(Packet::new("NAT"));
        }

        // `WriteByte( 0 ); Write( m_oGUID );` — the GUID is payload, not a child, and
        // the zero before it is the child-stream terminator. `Packet::encode` inserts
        // exactly one of those between children and a non-empty payload, so writing
        // one here as well would emit two and shift every byte after them.
        p.payload = self.guid.to_vec();
        Ok(p)
    }

    /// Decode a `Q2` packet.
    pub fn from_packet(packet: &Packet) -> Result<Query, G2Error> {
        if packet.name != b"Q2" {
            return Err(G2Error::BadName(
                String::from_utf8_lossy(&packet.name).into_owned(),
            ));
        }
        let mut q = Query::default();
        for child in &packet.children {
            match child.name.as_slice() {
                b"URN" if q.hash.is_none() => q.hash = Some(Hash::from_body(&child.payload)?),
                // Further URNs are alternative digests for the same file, which the
                // writer never emits but the reader accepts.
                b"URN" => {}
                b"DN" => q.keywords = Some(String::from_utf8_lossy(&child.payload).into_owned()),
                b"MD" => q.metadata = Some(String::from_utf8_lossy(&child.payload).into_owned()),
                b"UDP" => {
                    if child.payload.len() < 6 {
                        return Err(G2Error::BodyTooShort {
                            what: "Q2/UDP",
                            want: 6,
                            got: child.payload.len(),
                        });
                    }
                    let mut addr = [0u8; 4];
                    addr.copy_from_slice(&child.payload[..4]);
                    let mut port = [0u8; 2];
                    port.copy_from_slice(&child.payload[4..6]);
                    let key = if child.payload.len() >= 10 {
                        Some(u32::from_be_bytes(child.payload[6..10].try_into().unwrap()))
                    } else {
                        None
                    };
                    q.udp = Some(UdpEndpoint {
                        addr,
                        port: u16::from_be_bytes(port),
                        key,
                    });
                }
                b"QKY" => {
                    if child.payload.len() < 4 {
                        return Err(G2Error::BodyTooShort {
                            what: "Q2/QKY",
                            want: 4,
                            got: child.payload.len(),
                        });
                    }
                    q.query_key = Some(u32::from_be_bytes(child.payload[..4].try_into().unwrap()));
                }
                b"SZR" => match child.payload.len() {
                    8 => {
                        let lo = u32::from_be_bytes(child.payload[..4].try_into().unwrap());
                        let hi = u32::from_be_bytes(child.payload[4..].try_into().unwrap());
                        q.min_size = Some(lo as u64);
                        q.max_size = if hi == 0xFFFF_FFFF { None } else { Some(hi as u64) };
                    }
                    16 => {
                        let lo = u64::from_be_bytes(child.payload[..8].try_into().unwrap());
                        let hi = u64::from_be_bytes(child.payload[8..].try_into().unwrap());
                        q.min_size = Some(lo);
                        q.max_size = if hi == 0xFFFF_FFFF { None } else { Some(hi) };
                    }
                    n => {
                        return Err(G2Error::BodyTooShort {
                            what: "Q2/SZR",
                            want: 8,
                            got: n,
                        })
                    }
                },
                b"I" => {
                    for field in child.payload.split(|&b| b == 0) {
                        match field {
                            b"URL" => q.want_url = true,
                            b"DN" => q.want_dn = true,
                            b"MD" => q.want_metadata = true,
                            b"COM" => q.want_comments = true,
                            b"PFS" => q.want_partial = true,
                            _ => {}
                        }
                    }
                }
                b"NAT" => q.firewall = true,
                _ => {}
            }
        }

        // The parser strips the child-stream terminator, so a payload of exactly the
        // GUID is the well-formed case. A 17-byte payload starting with zero is what
        // a peer that wrote the separator twice produces; accept it rather than
        // shifting the GUID by one byte.
        if packet.payload.len() == 16 {
            q.guid.copy_from_slice(&packet.payload);
        } else if packet.payload.len() >= 17 && packet.payload[0] == 0 {
            q.guid.copy_from_slice(&packet.payload[1..17]);
        }
        Ok(q)
    }
}
