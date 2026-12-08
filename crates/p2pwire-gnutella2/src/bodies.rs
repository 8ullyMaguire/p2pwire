//! Typed bodies for the G2 packets whose contents a client actually needs.
//!
//! [`crate::Packet`] frames and names a packet; it says nothing about what a child named `NA`
//! contains. These types do, and every width and byte order below is taken from Shareaza's
//! own builder and parser rather than from prose, because the prose is not available (the
//! `g2.doxu.org` wiki refused connections when this was written).
//!
//! ## Why every field here is little-endian
//!
//! Shareaza writes the LNI node address with `WriteLongLE` for the IP and `WriteShortBE` for
//! the port, and the library counters with `WriteLongBE`. Modelling that as a mixed-endian
//! packet is wrong. `Packet.h` defines the `BE` writers as:
//!
//! ```text
//! *(WORD*)( m_pBuffer + m_nLength ) = m_bBigEndian ? swapEndianess( nValue ) : nValue;
//! ```
//!
//! so `BE` means "swap only if this packet's big-endian flag is set". The flag is set only
//! when a packet declares it (control byte bit 1), and an ordinary LNI does not. On the wire
//! therefore **every** field of a normal LNI is little-endian, and the `BE` suffix in the C++
//! names a conditional swap, not a wire order.

use crate::{G2Error, Packet};

/// How many bytes a `PUSH` body must have: Shareaza's `OnPush` calls
/// `SkipCompound(nLength, 6)` before reading, so anything shorter is dropped.
pub const PUSH_LEN: usize = 6;

/// A parsed `LNI` (Local Node Info).
///
/// Every field is optional in the type because Shareaza's `OnLNI` treats each child
/// independently: a node may omit `HS` and `QK` (a leaf must), may report `FW` or not, and
/// may send no address at all (0.0.0.0:0 is explicitly skipped rather than stored).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lni {
    /// `NA`: the node's reachable address, `None` when absent or 0.0.0.0:0.
    pub address: Option<(std::net::Ipv4Addr, u16)>,
    /// `GU`: the 16-byte node GUID.
    pub guid: Option<[u8; 16]>,
    /// `VE`: the four-character vendor code, no terminator.
    pub vendor: Option<[u8; 4]>,
    /// `LS`: files shared and total volume in KiB.
    pub library: Option<(u32, u32)>,
    /// `FW`: present and zero-length means the node is firewalled or cannot accept TCP.
    pub firewalled: bool,
    /// `HS`: leaf count then leaf capacity. Hubs only.
    pub hub_status: Option<(u16, u16)>,
    /// `QK`: present means the node is a hub that accepts query keys.
    pub query_key: bool,
}

impl Lni {
    /// Parse an `LNI` packet.
    ///
    /// A child that is too short for its own field is a [`G2Error::BodyTooShort`] rather than
    /// being silently ignored: Shareaza checks `nLength >= N` before reading and skips the
    /// child, but for an implementing client a malformed length is information worth
    /// surfacing, and a strict reader cannot be fooled into reading adjacent children.
    pub fn parse(packet: &Packet) -> Result<Lni, G2Error> {
        if &packet.name[..] != b"LNI" {
            return Err(G2Error::BodyTooShort {
                what: "LNI",
                want: 3,
                got: packet.name.len(),
            });
        }
        let mut lni = Lni::default();
        for c in &packet.children {
            match &c.name[..] {
                b"NA" => {
                    if c.payload.len() < 6 {
                        return Err(G2Error::BodyTooShort {
                            what: "LNI/NA",
                            want: 6,
                            got: c.payload.len(),
                        });
                    }
                    let ip = std::net::Ipv4Addr::new(
                        c.payload[0],
                        c.payload[1],
                        c.payload[2],
                        c.payload[3],
                    );
                    let port = u16::from_le_bytes([c.payload[4], c.payload[5]]);
                    // OnLNI: "skip 0.0.0.0:0".
                    if port != 0 && ip.octets() != [0, 0, 0, 0] {
                        lni.address = Some((ip, port));
                    }
                }
                b"GU" => {
                    if c.payload.len() < 16 {
                        return Err(G2Error::BodyTooShort {
                            what: "LNI/GU",
                            want: 16,
                            got: c.payload.len(),
                        });
                    }
                    let mut g = [0u8; 16];
                    g.copy_from_slice(&c.payload[..16]);
                    lni.guid = Some(g);
                }
                b"VE" => {
                    if c.payload.len() < 4 {
                        return Err(G2Error::BodyTooShort {
                            what: "LNI/VE",
                            want: 4,
                            got: c.payload.len(),
                        });
                    }
                    let mut v = [0u8; 4];
                    v.copy_from_slice(&c.payload[..4]);
                    lni.vendor = Some(v);
                }
                b"LS" => {
                    if c.payload.len() < 8 {
                        return Err(G2Error::BodyTooShort {
                            what: "LNI/LS",
                            want: 8,
                            got: c.payload.len(),
                        });
                    }
                    let files = u32::from_le_bytes([
                        c.payload[0],
                        c.payload[1],
                        c.payload[2],
                        c.payload[3],
                    ]);
                    let volume = u32::from_le_bytes([
                        c.payload[4],
                        c.payload[5],
                        c.payload[6],
                        c.payload[7],
                    ]);
                    lni.library = Some((files, volume));
                }
                b"FW" => lni.firewalled = true,
                b"HS" => {
                    if c.payload.len() < 4 {
                        return Err(G2Error::BodyTooShort {
                            what: "LNI/HS",
                            want: 4,
                            got: c.payload.len(),
                        });
                    }
                    lni.hub_status = Some((
                        u16::from_le_bytes([c.payload[0], c.payload[1]]),
                        u16::from_le_bytes([c.payload[2], c.payload[3]]),
                    ));
                }
                b"QK" => lni.query_key = true,
                // Shareaza seeks to the end of any child it does not know, so an extension
                // here must not be an error.
                _ => {}
            }
        }
        Ok(lni)
    }
}

/// A parsed `PUSH` body: where a firewalled peer should connect back to.
///
/// Shareaza's `OnPush` reads a 4-byte address and a 2-byte port and then refuses several
/// classes of value outright, which this type makes visible instead of silently dropping:
///
/// * a zero port (`!nPort`) - there is nowhere to connect;
/// * a firewalled or reserved address (`IsFirewalledAddress`, `IsReserved`) - pushing to
///   0.0.0.0, a loopback or an RFC 1918 address is a request that cannot be honoured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Push {
    /// The address the peer is asked to connect back to.
    pub address: std::net::Ipv4Addr,
    /// The port on that address.
    pub port: u16,
}

/// Why a `PUSH` body was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushRefusal {
    /// Fewer than [`PUSH_LEN`] bytes.
    TooShort {
        /// How many bytes arrived.
        got: usize,
    },
    /// Port zero: nothing to connect to.
    ZeroPort,
    /// A loopback, private, link-local, unspecified or broadcast address.
    UnusableAddress(std::net::Ipv4Addr),
}

impl std::fmt::Display for PushRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PushRefusal::TooShort { got } => {
                write!(f, "PUSH body is {got} bytes, needs {PUSH_LEN}")
            }
            PushRefusal::ZeroPort => write!(f, "PUSH names port 0"),
            PushRefusal::UnusableAddress(a) => {
                write!(f, "PUSH names {a}, which is not reachable")
            }
        }
    }
}

impl Push {
    /// Parse and validate a `PUSH` body.
    ///
    /// Validation is part of parsing rather than left to the caller because Shareaza does it
    /// in the same function: a `PUSH` naming port 0 or a reserved address is a packet a
    /// client must drop, not one it should hand onwards and hope.
    pub fn parse(payload: &[u8]) -> Result<Push, PushRefusal> {
        if payload.len() < PUSH_LEN {
            return Err(PushRefusal::TooShort { got: payload.len() });
        }
        let address = std::net::Ipv4Addr::new(payload[0], payload[1], payload[2], payload[3]);
        let port = u16::from_le_bytes([payload[4], payload[5]]);
        if port == 0 {
            return Err(PushRefusal::ZeroPort);
        }
        if is_unusable(address) {
            return Err(PushRefusal::UnusableAddress(address));
        }
        Ok(Push { address, port })
    }

    /// Serialise the body.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PUSH_LEN);
        out.extend_from_slice(&self.address.octets());
        out.extend_from_slice(&self.port.to_le_bytes());
        out
    }
}

/// Whether pushing to this address cannot work.
///
/// This is the classification Shareaza splits between `IsFirewalledAddress` and `IsReserved`,
/// applied to the same set of ranges that can never be a real peer's public address.
fn is_unusable(a: std::net::Ipv4Addr) -> bool {
    a.is_unspecified()          // 0.0.0.0
        || a.is_loopback()      // 127/8
        || a.is_private()       // 10/8, 172.16/12, 192.168/16
        || a.is_link_local()    // 169.254/16
        || a.is_broadcast()     // 255.255.255.255
        || a.is_documentation()
}
