//! Gnutella, the original unstructured P2P network: a 23-byte header carrying a
//! **descriptor** type, followed by a payload whose shape depends on that type.
//!
//! The header, from the Gnutella 0.4 / 0.6 drafts (both give byte offsets 0–22):
//!
//! ```text
//! bytes 0-15   message ID, a 16-byte GUID
//! byte  16     payload descriptor (0x00 Ping, 0x01 Pong, 0x02 Bye,
//!              0x40 Push, 0x80 Query, 0x81 QueryHit)
//! byte  17     TTL
//! byte  18     Hops
//! bytes 19-22  payload length, LITTLE-endian
//! ```
//!
//! That is **23 bytes**, not 22. The offsets above are inclusive (`19-22` is four
//! bytes), and adding them gives 16 + 1 + 1 + 1 + 4 = 23; "22-byte header" is a common
//! miscount that desynchronises a servent on its first message. `HEADER_LEN` is 23 and
//! a test pins it against the offsets rather than against a remembered number.
//!
//! Two more rules that matter:
//!
//! * the payload length is **little-endian** while every IP address in a payload is
//!   **big-endian** — the drafts say so explicitly, and getting one of the two wrong is
//!   invisible until a message crosses 16 MB or an address is logged backwards;
//! * `TTL + Hops` is invariant across forwarding: a servent decrements TTL and
//!   increments Hops, so `TTL(0) = TTL(i) + Hops(i)`. A servent that increments both,
//!   or neither, leaks messages past their intended depth.
//!
//! What ships: the header, Ping, Pong, Query, and the GGEP extension block. QueryHit's
//! result set, Push, Bye and the connection handshake are **not** here, and
//! `tests/claims.rs` names them UNVERIFIED.

pub mod ggep;

#[allow(unused_imports)]
pub use ggep::{GgepBlock, GgepError};

/// The header length, from the drafts' byte offsets: 16 + 1 + 1 + 1 + 4.
pub const HEADER_LEN: usize = 23;

/// The largest payload a servent should accept. The drafts say messages SHOULD NOT
/// exceed 4 kB and queries SHOULD be dropped above it.
pub const MAX_PAYLOAD: usize = 4 * 1024;

/// Descriptor types.
pub mod kind {
    pub const PING: u8 = 0x00;
    pub const PONG: u8 = 0x01;
    pub const BYE: u8 = 0x02;
    pub const PUSH: u8 = 0x40;
    pub const QUERY: u8 = 0x80;
    pub const QUERY_HIT: u8 = 0x81;
}

/// Errors from framing or a descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GnuError {
    /// No terminating NUL where the descriptor requires one.
    MissingNul,
    /// A fixed-length payload was the wrong size.
    WrongSize {
        /// Which descriptor.
        what: &'static str,
        /// What the draft requires.
        want: usize,
        /// What arrived.
        got: usize,
    },
    /// The payload declares a length beyond [`MAX_PAYLOAD`].
    PayloadTooLarge(usize),
    /// A string was not valid UTF-8.
    NotUtf8,
    /// A GGEP block was malformed.
    Ggep(ggep::GgepError),
}

impl std::fmt::Display for GnuError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GnuError::MissingNul => write!(f, "descriptor payload has no terminating NUL"),
            GnuError::WrongSize { what, want, got } => {
                write!(f, "{what} is {got} bytes, the draft requires {want}")
            }
            GnuError::PayloadTooLarge(n) => write!(f, "payload of {n} exceeds {MAX_PAYLOAD}"),
            GnuError::NotUtf8 => write!(f, "not UTF-8"),
            GnuError::Ggep(e) => write!(f, "GGEP: {e}"),
        }
    }
}

impl std::error::Error for GnuError {}

impl From<ggep::GgepError> for GnuError {
    fn from(e: ggep::GgepError) -> GnuError {
        GnuError::Ggep(e)
    }
}

/// A message header plus whatever payload follows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// The 16-byte GUID. Byte 8 SHOULD be `0xff` for a modern servent, byte 15 reserved
    /// as `0`; those are conventions, not framing, so they are preserved verbatim.
    pub id: [u8; 16],
    /// The payload descriptor, one of [`kind`].
    pub kind: u8,
    pub ttl: u8,
    pub hops: u8,
    /// The payload bytes exactly as they arrived. Descriptors are parsed from this on
    /// demand by [`Message::descriptor`], because a servent commonly forwards a message
    /// it does not itself understand, and re-encoding would change the bytes.
    pub payload: Vec<u8>,
}

impl Message {
    /// Build a message.
    pub fn new(id: [u8; 16], kind: u8, ttl: u8, hops: u8, payload: Vec<u8>) -> Message {
        Message {
            id,
            kind,
            ttl,
            hops,
            payload,
        }
    }

    /// `TTL + Hops`, the quantity the drafts keep invariant while a message is forwarded.
    ///
    /// `TTL(0) = TTL(i) + Hops(i)`, so a servent that receives a message must leave this
    /// sum unchanged when it re-emits: decrement TTL, increment Hops.
    pub fn life(&self) -> u16 {
        self.ttl as u16 + self.hops as u16
    }

    /// Serialise to the wire.
    ///
    /// The payload length is little-endian, per the drafts' Note 2.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.payload.len());
        out.extend_from_slice(&self.id);
        out.push(self.kind);
        out.push(self.ttl);
        out.push(self.hops);
        out.extend_from_slice(&(self.payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    /// Parse one message from the front of `buf`, returning it and the bytes consumed.
    ///
    /// `Ok(None)` means the message is incomplete — Gnutella runs over TCP and one read
    /// may hold a partial message or several whole ones.
    pub fn parse(buf: &[u8]) -> Result<Option<(Message, usize)>, GnuError> {
        if buf.len() < HEADER_LEN {
            return Ok(None);
        }
        let mut id = [0u8; 16];
        id.copy_from_slice(&buf[0..16]);
        let kind = buf[16];
        let ttl = buf[17];
        let hops = buf[18];
        let len = u32::from_le_bytes([buf[19], buf[20], buf[21], buf[22]]) as usize;
        let total = HEADER_LEN + len;
        if buf.len() < total {
            return Ok(None);
        }
        Ok(Some((
            Message {
                id,
                kind,
                ttl,
                hops,
                payload: buf[HEADER_LEN..total].to_vec(),
            },
            total,
        )))
    }

    /// Parse every whole message in `buf`, reporting how many bytes were used.
    pub fn parse_all(buf: &[u8]) -> Result<(Vec<Message>, usize), GnuError> {
        let mut out = Vec::new();
        let mut at = 0;
        while let Some((m, used)) = Message::parse(&buf[at..])? {
            out.push(m);
            at += used;
        }
        Ok((out, at))
    }

    /// Interpret the payload as the descriptor its type says it is.
    pub fn descriptor(&self) -> Result<Descriptor, GnuError> {
        Descriptor::parse(self.kind, &self.payload)
    }
}

/// The Ping descriptor: no payload at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Ping;

/// The Pong descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pong {
    /// The port the responding host accepts connections on.
    pub port: u16,
    /// The responding host's address. **Big-endian** in the payload, unlike every other
    /// integer in the protocol header.
    pub ip: [u8; 4],
    pub shared_files: u32,
    pub shared_kilobytes: u32,
    /// An optional GGEP block from byte 14 onward.
    pub ggep: Option<ggep::GgepBlock>,
}

/// The Query descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    /// Minimum speed in kB/s that a responder should be able to sustain.
    pub min_speed: u16,
    /// The NUL-terminated search string.
    pub criteria: String,
    /// Whatever followed the NUL: GGEP, HUGE or XML blocks. Passed through rather than
    /// parsed, because a servent must forward them even when it does not understand them.
    pub extensions: Vec<u8>,
}

/// A parsed descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Descriptor {
    Ping,
    Pong(Pong),
    Query(Query),
    /// A type this crate does not model, kept as raw bytes so it can be forwarded.
    Unknown { kind: u8, payload: Vec<u8> },
}

impl Descriptor {
    /// Parse `payload` as the descriptor named by `kind`.
    pub fn parse(kind: u8, payload: &[u8]) -> Result<Descriptor, GnuError> {
        match kind {
            kind::PING => {
                if !payload.is_empty() {
                    return Err(GnuError::WrongSize {
                        what: "Ping",
                        want: 0,
                        got: payload.len(),
                    });
                }
                Ok(Descriptor::Ping)
            }
            kind::PONG => {
                // 2 port + 4 ip + 4 files + 4 kilobytes = 14, then optional GGEP.
                if payload.len() < 14 {
                    return Err(GnuError::WrongSize {
                        what: "Pong",
                        want: 14,
                        got: payload.len(),
                    });
                }
                let ggep = if payload.len() > 14 {
                    ggep::GgepBlock::parse(&payload[14..]).ok()
                } else {
                    None
                };
                Ok(Descriptor::Pong(Pong {
                    port: u16::from_le_bytes([payload[0], payload[1]]),
                    // Big-endian: the drafts say so in a note of their own.
                    ip: [payload[2], payload[3], payload[4], payload[5]],
                    shared_files: u32::from_le_bytes([
                        payload[6], payload[7], payload[8], payload[9],
                    ]),
                    shared_kilobytes: u32::from_le_bytes([
                        payload[10],
                        payload[11],
                        payload[12],
                        payload[13],
                    ]),
                    ggep,
                }))
            }
            kind::QUERY => {
                if payload.len() < 2 {
                    return Err(GnuError::WrongSize {
                        what: "Query",
                        want: 2,
                        got: payload.len(),
                    });
                }
                let min_speed = u16::from_le_bytes([payload[0], payload[1]]);
                let rest = &payload[2..];
                let Some(nul) = rest.iter().position(|b| *b == 0) else {
                    return Err(GnuError::MissingNul);
                };
                let criteria = std::str::from_utf8(&rest[..nul])
                    .map_err(|_| GnuError::NotUtf8)?
                    .to_string();
                Ok(Descriptor::Query(Query {
                    min_speed,
                    criteria,
                    extensions: rest[nul + 1..].to_vec(),
                }))
            }
            other => Ok(Descriptor::Unknown {
                kind: other,
                payload: payload.to_vec(),
            }),
        }
    }

    /// The descriptor type byte.
    pub fn kind(&self) -> u8 {
        match self {
            Descriptor::Ping => kind::PING,
            Descriptor::Pong(_) => kind::PONG,
            Descriptor::Query(_) => kind::QUERY,
            Descriptor::Unknown { kind, .. } => *kind,
        }
    }

    /// Serialise the payload only.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Descriptor::Ping => Vec::new(),
            Descriptor::Pong(p) => {
                let mut out = Vec::with_capacity(14);
                out.extend_from_slice(&p.port.to_le_bytes());
                out.extend_from_slice(&p.ip); // big-endian on the wire, stored as bytes
                out.extend_from_slice(&p.shared_files.to_le_bytes());
                out.extend_from_slice(&p.shared_kilobytes.to_le_bytes());
                out
            }
            Descriptor::Query(q) => {
                let mut out = Vec::with_capacity(2 + q.criteria.len() + 1 + q.extensions.len());
                out.extend_from_slice(&q.min_speed.to_le_bytes());
                out.extend_from_slice(q.criteria.as_bytes());
                out.push(0);
                out.extend_from_slice(&q.extensions);
                out
            }
            Descriptor::Unknown { payload, .. } => payload.clone(),
        }
    }
}

/// A servent's own message ID for a new descriptor.
///
/// The drafts' convention: byte 8 `0xff` marks a modern servent, byte 15 is reserved as
/// `0`, and the rest are random. `seed` supplies the randomness so a test can pin it.
pub fn make_id(seed: [u8; 15]) -> [u8; 16] {
    let mut id = [0u8; 16];
    id[..8].copy_from_slice(&seed[..8]);
    id[8] = 0xff;
    id[9..15].copy_from_slice(&seed[8..14]);
    // Byte 15 is reserved for future use and MUST be 0; `id` is already zeroed, so it is
    // left alone rather than assigned a computed zero.
    let _ = seed[14];
    id
}
