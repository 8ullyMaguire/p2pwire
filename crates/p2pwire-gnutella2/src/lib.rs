//! Gnutella2 — Shareaza's own protocol, and **not** a variant of Gnutella: the framing,
//! the packet model and the post-handshake protocol are all different. Only the initial
//! handshake is shared with Gnutella 0.6, and only so that a connection can be negotiated
//! without foreknowledge of the other side.
//!
//! # Framing
//!
//! ```text
//! | control | length (0-3 bytes) | name (1-8 bytes) | children… | payload |
//! ```
//!
//! The control byte's bits, from the G2 packet-structure spec and matching Shareaza's
//! `G2_FLAG_*` constants exactly:
//!
//! ```text
//! bits 7-6  Len_Len, the number of bytes in the length field (0-3)
//! bits 5-3  Name_Len - 1 (so a name is 1-8 bytes; an unnamed packet is impossible)
//! bit  2    CF, compound: this packet contains child packets
//! bit  1    BE, big-endian: multi-byte values in this packet AND its children
//! bit  0    reserved
//! ```
//!
//! Three traps, each pinned by a test:
//!
//! * **a zero control byte is not a packet** — it terminates a packet stream. A packet
//!   whose name is one byte and whose length is zero would encode as `0x00` and vanish,
//!   which the spec anticipates: such a packet MUST be written with CF set (`0x04`). This
//!   encoder does that automatically; `marker_packets_get_a_non_zero_control_byte` pins it.
//! * **children come before the payload**, and their end is marked either by a zero
//!   control byte or by the parent's remaining length running out. So the parent's length
//!   covers children *and* payload and cannot be written until the children are encoded.
//! * **the length field's byte order is the packet's own**, set by BE. Shareaza writes it
//!   in host order (little-endian on x86) and reads it back the same way; the spec says the
//!   length follows the root packet's byte order. Both directions are implemented and
//!   tested, because a BE child inside an LE parent is legal.
//!
//! # The independent witness
//!
//! Shareaza 2.2.1.0's `G2Packet.cpp` is the reference implementation, and its `GetTo`
//! function hard-codes the byte layout of a `TO` packet: `0x48 0x10 'T' 'O'`. Decoding
//! `0x48` as `Len_Len=1, Name_Len-1=1, CF=0, BE=0` gives a one-byte length, a two-byte
//! name and no flags — which is exactly the packet Shareaza expects. That byte string is
//! used as a pinned vector in `tests/against_shareaza.rs`.

pub mod bodies;
pub mod crawl;
pub mod discovery;
pub mod handshake;
pub mod haw;
pub mod hit;
pub mod khl;
pub mod ping;
pub mod query;

pub use crawl::{CrawlAnswer, CrawlKind, CrawlNode, CrawlRequest, Gps};
pub use discovery::Discovery;
pub use handshake::{Block, Decision, ErrorLine, HandshakeError, StatusKind};
pub use haw::Haw;
pub use hit::{Hash, Hit, QueryHit};
pub use khl::{Hub, Khl};
pub use ping::{Ping, Pong};
pub use query::{Query, UdpEndpoint};

/// The largest a length field may be, per Shareaza's `ASSERT( nLength <= 0xFFFFFF )`.
pub const MAX_LENGTH: usize = 0xff_ffff;

/// Control byte flags, identical to Shareaza's `G2Packet.h`.
pub mod flags {
    /// `G2_FLAG_COMPOUND` — the packet contains child packets.
    pub const COMPOUND: u8 = 0x04;
    /// `G2_FLAG_BIG_ENDIAN` — multi-byte values, including the length, are big-endian.
    pub const BIG_ENDIAN: u8 = 0x02;
}

/// Well-known root packet names, from Shareaza's `G2Packet.h`.
pub mod names {
    pub const TO: &str = "TO";
    pub const PING: &str = "PI";
    pub const PONG: &str = "PO";
    pub const QUERY_ACK: &str = "QA";
    pub const LOCAL_NODE_INFO: &str = "LNI";
    pub const KNOWN_HUBS: &str = "KHL";
    pub const HUB_ADVERTISE: &str = "HAW";
    pub const QUERY_HIT_TABLE: &str = "QHT";
    pub const QUERY_KEY_REQ: &str = "QKR";
    pub const QUERY_KEY_ANSWER: &str = "QKA";
    pub const QUERY: &str = "Q2";
    pub const HIT: &str = "QH2";
    pub const PUSH: &str = "PUSH";
    pub const CRAWL_REQ: &str = "CRAWLR";
    pub const CRAWL_ANSWER: &str = "CRAWLA";
    pub const DISCOVERY_REQ: &str = "DISCR";
    pub const DISCOVERY_ANSWER: &str = "DISCA";
    pub const DISCOVERY_HUB: &str = "DISCH";
}

/// Errors from framing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum G2Error {
    /// A zero control byte, i.e. the end of a packet stream.
    EndOfStream,
    /// The buffer ended before the packet did.
    Truncated,
    /// A name was empty or longer than 8 bytes, or contained a NUL.
    BadName(String),
    /// The packet's length exceeds [`MAX_LENGTH`].
    TooLong(usize),
    /// The reserved control-byte bit was set, so the control byte is not one this
    /// implementation understands and everything after it would be misparsed.
    ReservedFlag(u8),
    /// A child packet extended beyond its parent.
    ChildOverrunsParent,
    /// A `URN` child named a digest Shareaza does not know, or carried a digest
    /// shorter than that name requires. The string says which.
    BadUrn(String),
    /// A `HAW` advertisement carried no `/NA` child or a zero port, so there is
    /// nothing to cache or relay.
    HawWithoutAddress,
    /// A vendor code was longer than the four characters peers read.
    BadVendor(String),
    /// A `Q2` query carried neither a digest nor keywords, so there is nothing to
    /// match on. Shareaza's `ToG2Packet` would emit a query no peer can answer.
    QueryWithoutCriteria,
    /// A hit descriptor carried no `URN`, so it names no file. Shareaza ends its
    /// reader with `if ( ! HasHash() ) AfxThrowUserException()`.
    HitWithoutHash,
    /// A hit's group identifier was above 7. Readers clamp; this crate refuses to
    /// write a value that means something else on the wire.
    BadGroup(u8),
    /// A packet body was shorter than the field it was supposed to contain.
    BodyTooShort {
        /// Which packet and child, e.g. `LNI/NA`.
        what: &'static str,
        /// The bytes the field needs.
        want: usize,
        /// The bytes present.
        got: usize,
    },
}

impl std::fmt::Display for G2Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            G2Error::EndOfStream => write!(f, "zero control byte: end of packet stream"),
            G2Error::Truncated => write!(f, "buffer ended inside a packet"),
            G2Error::BadName(s) => write!(f, "packet name {s:?} is not 1-8 non-NUL bytes"),
            G2Error::TooLong(n) => write!(f, "length {n} exceeds {MAX_LENGTH}"),
            G2Error::ReservedFlag(b) => {
                write!(f, "reserved control-byte bit set: {b:#04x}")
            }
            G2Error::ChildOverrunsParent => write!(f, "a child packet extends past its parent"),
            G2Error::BadUrn(s) => write!(f, "URN {s} is not one Shareaza accepts"),
            G2Error::HawWithoutAddress => write!(f, "advertisement carries no usable address"),
            G2Error::BadVendor(v) => write!(f, "vendor {v:?} is longer than 4 bytes"),
            G2Error::QueryWithoutCriteria => write!(f, "query carries no hash and no keywords"),
            G2Error::HitWithoutHash => write!(f, "hit descriptor carries no URN"),
            G2Error::BadGroup(g) => write!(f, "group identifier {g} is above 7"),
            G2Error::BodyTooShort { what, want, got } => {
                write!(f, "{what} needs {want} bytes, got {got}")
            }
        }
    }
}

impl std::error::Error for G2Error {}

/// A Gnutella2 packet: a named node with optional children and an optional payload.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Packet {
    /// The type name, 1-8 bytes, case-sensitive, meaningful only in the parent's
    /// namespace. So `X/A` and `Y/A` are different packets.
    pub name: Vec<u8>,
    /// Child packets. They occupy the front of the packet's length, before the payload.
    pub children: Vec<Packet>,
    /// The payload, which follows the children.
    pub payload: Vec<u8>,
    /// Whether this packet's length field is big-endian. Inherited by children on the
    /// wire (the spec says BE applies to the packet *and its children*), but stored per
    /// packet so a decoder can round-trip a mixed tree.
    pub big_endian: bool,
}

impl Packet {
    /// A packet with a name and nothing else.
    pub fn new(name: &str) -> Packet {
        Packet {
            name: name.as_bytes().to_vec(),
            ..Packet::default()
        }
    }

    /// A packet with a name and a payload.
    pub fn with_payload(name: &str, payload: Vec<u8>) -> Packet {
        Packet {
            payload,
            ..Packet::new(name)
        }
    }

    /// Add a child, returning self so trees can be built in one expression.
    pub fn child(mut self, c: Packet) -> Packet {
        self.children.push(c);
        self
    }

    /// Mark this packet big-endian.
    pub fn be(mut self) -> Packet {
        self.big_endian = true;
        self
    }

    /// Find the first child with this name, i.e. this packet's namespace.
    pub fn child_named(&self, name: &str) -> Option<&Packet> {
        self.children.iter().find(|c| c.name == name.as_bytes())
    }

    /// This packet's total length: children in their entirety plus the payload, and the
    /// zero terminator when one is needed.
    ///
    /// The terminator is needed when there are children and a payload, because otherwise
    /// the decoder cannot tell where the children stop. When the payload is empty, the end
    /// of the parent's length already marks the end, so the terminator is omitted — the
    /// spec allows either, and omitting it is two bytes smaller.
    fn body_len(&self) -> Result<usize, G2Error> {
        let mut n = self.payload.len();
        for c in &self.children {
            n += c.encode()?.len();
        }
        if !self.children.is_empty() && !self.payload.is_empty() {
            n += 1;
        }
        Ok(n)
    }

    /// Serialise this packet. The returned bytes are the whole packet, header included.
    pub fn encode(&self) -> Result<Vec<u8>, G2Error> {
        if self.name.is_empty() || self.name.len() > 8 || self.name.contains(&0) {
            return Err(G2Error::BadName(
                String::from_utf8_lossy(&self.name).into_owned(),
            ));
        }
        let body = self.body_len()?;
        if body > MAX_LENGTH {
            return Err(G2Error::TooLong(body));
        }

        // Shareaza's `WritePacket` starts from `nLenLen = 1` and only grows it, so a
        // zero-length packet still carries a zero length byte. Matching that is not
        // cosmetic: a `/PO` is `40 00 50 4f` on Shareaza's wire and three bytes on a
        // wire that omits the field, so every length in a stream would be off by the
        // number of empty packets before it.
        let len_len = if body <= 0xff {
            1
        } else if body <= 0xffff {
            2
        } else {
            3
        };
        let compound = !self.children.is_empty();

        let mut control = ((len_len as u8) << 6) | (((self.name.len() - 1) as u8) << 3);
        if compound {
            control |= flags::COMPOUND;
        }
        if self.big_endian {
            control |= flags::BIG_ENDIAN;
        }
        let mut out = Vec::with_capacity(1 + len_len + self.name.len() + body);
        out.push(control);
        match len_len {
            0 => {}
            1 => out.push(body as u8),
            2 => {
                let [a, b] = (body as u16).to_be_bytes();
                if self.big_endian {
                    out.extend_from_slice(&[a, b]);
                } else {
                    out.extend_from_slice(&[b, a]);
                }
            }
            3 => {
                let [a, b, c] = [
                    ((body >> 16) & 0xff) as u8,
                    ((body >> 8) & 0xff) as u8,
                    (body & 0xff) as u8,
                ];
                if self.big_endian {
                    out.extend_from_slice(&[a, b, c]);
                } else {
                    out.extend_from_slice(&[c, b, a]);
                }
            }
            _ => unreachable!("len_len is 0..=3 by construction"),
        }
        out.extend_from_slice(&self.name);

        for c in &self.children {
            out.extend_from_slice(&c.encode()?);
        }
        if !self.children.is_empty() && !self.payload.is_empty() {
            out.push(0); // end of the child packet stream
        }
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// Parse one packet from the front of `buf`, returning it and the bytes consumed.
    ///
    /// `big_endian` is the byte order inherited from the parent (or chosen by the caller
    /// for a root packet). A packet's own BE bit overrides it *for that packet and its
    /// children*, which is why the value is threaded through rather than read once.
    pub fn parse(buf: &[u8], big_endian: bool) -> Result<(Packet, usize), G2Error> {
        let Some(&control) = buf.first() else {
            return Err(G2Error::Truncated);
        };
        if control == 0 {
            return Err(G2Error::EndOfStream);
        }
        if control & 0x01 != 0 {
            return Err(G2Error::ReservedFlag(control));
        }
        let len_len = ((control & 0xc0) >> 6) as usize;
        let name_len = ((control & 0x38) >> 3) as usize + 1;
        let compound = control & flags::COMPOUND != 0;
        let be = big_endian || control & flags::BIG_ENDIAN != 0;

        let mut at = 1;
        if buf.len() < at + len_len + name_len {
            return Err(G2Error::Truncated);
        }
        let mut length = 0usize;
        for i in 0..len_len {
            let b = buf[at + i] as usize;
            if be {
                length = (length << 8) | b;
            } else {
                length |= b << (8 * i);
            }
        }
        at += len_len;
        if length > MAX_LENGTH {
            return Err(G2Error::TooLong(length));
        }

        let name = buf[at..at + name_len].to_vec();
        at += name_len;
        if name.contains(&0) {
            return Err(G2Error::BadName(
                String::from_utf8_lossy(&name).into_owned(),
            ));
        }
        if buf.len() < at + length {
            return Err(G2Error::Truncated);
        }
        let body = &buf[at..at + length];
        at += length;

        let (children, payload) = if compound && length > 0 {
            // Children sit at the front of the body; a zero control byte ends them, and so
            // does the body running out.
            let mut children = Vec::new();
            let mut pos = 0;
            while pos < body.len() {
                if body[pos] == 0 {
                    pos += 1;
                    break;
                }
                let (c, used) = Packet::parse(&body[pos..], be)?;
                if used == 0 || pos + used > body.len() {
                    return Err(G2Error::ChildOverrunsParent);
                }
                children.push(c);
                pos += used;
            }
            (children, body[pos..].to_vec())
        } else {
            (Vec::new(), body.to_vec())
        };

        Ok((
            Packet {
                name,
                children,
                payload,
                big_endian: be,
            },
            at,
        ))
    }

    /// Parse a whole stream of root packets, stopping at a zero control byte or the end of
    /// the buffer.
    pub fn parse_stream(buf: &[u8], big_endian: bool) -> Result<(Vec<Packet>, usize), G2Error> {
        let mut out = Vec::new();
        let mut at = 0;
        while at < buf.len() {
            if buf[at] == 0 {
                at += 1;
                break;
            }
            let (p, used) = Packet::parse(&buf[at..], big_endian)?;
            out.push(p);
            at += used;
        }
        Ok((out, at))
    }

    /// This packet's own type name as a root packet would carry it, e.g. `/QH2`.
    ///
    /// A packet holds no pointer to its parent, so this alone is **not** an absolute name inside a
    /// tree: `/X/A` and `/Y/A` are different types that both report `/A` here. Use
    /// [`Packet::absolute_name_under`] with the path the caller walked down through.
    pub fn absolute_name(&self) -> String {
        format!("/{}", String::from_utf8_lossy(&self.name))
    }

    /// The absolute type name of this packet under a parent's path: `"/QH2"` and a `TO` child give
    /// `"/QH2/TO"`, which is what makes `/X/A` and `/Y/A` comparable.
    ///
    /// The parent is an argument because the wire carries none: a nested packet is just bytes in
    /// its parent's body, and only the walk from the root knows where it sits.
    pub fn absolute_name_under(&self, parent: &str) -> String {
        format!(
            "{}/{}",
            parent.trim_end_matches('/'),
            String::from_utf8_lossy(&self.name)
        )
    }
}
