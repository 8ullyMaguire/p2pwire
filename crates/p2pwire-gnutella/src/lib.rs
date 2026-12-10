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

pub mod eqhd;
pub mod ggep;
pub mod handshake;

#[allow(unused_imports)]
pub use eqhd::{Eqhd, EqhdFlags};
pub use ggep::{GgepBlock, GgepError};
pub use handshake::{Handshake, Headers, Parsed, Start};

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
    /// A variable-length field ended before its terminator or fixed part.
    Truncated {
        /// Which descriptor.
        what: &'static str,
        /// How many bytes were needed at that point.
        need: usize,
        /// How many were available.
        got: usize,
    },
    /// A start line was neither a `GNUTELLA CONNECT/` request nor a `GNUTELLA/` answer.
    BadStartLine(String),
    /// A header line had no field name before its colon.
    BadHeader(String),
    /// A continuation line arrived before any field to continue.
    UnexpectedContinuation,
    /// More header lines than [`handshake::MAX_HEADER_LINES`].
    TooManyHeaders(usize),
    /// A QueryHit's `Number of Hits` disagreed with the entries actually present.
    HitCountMismatch {
        /// The count the payload declared.
        declared: usize,
        /// The number of complete entries found.
        found: usize,
    },
}

impl std::fmt::Display for GnuError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GnuError::BadStartLine(l) => write!(f, "not a handshake start line: {l}"),
            GnuError::BadHeader(l) => write!(f, "malformed header line: {l}"),
            GnuError::UnexpectedContinuation => {
                write!(f, "continuation line with no field before it")
            }
            GnuError::TooManyHeaders(n) => write!(
                f,
                "{n} header lines, the block holds at most {}",
                handshake::MAX_HEADER_LINES
            ),
            GnuError::MissingNul => write!(f, "descriptor payload has no terminating NUL"),
            GnuError::WrongSize { what, want, got } => {
                write!(f, "{what} is {got} bytes, the draft requires {want}")
            }
            GnuError::PayloadTooLarge(n) => write!(f, "payload of {n} exceeds {MAX_PAYLOAD}"),
            GnuError::NotUtf8 => write!(f, "not UTF-8"),
            GnuError::Ggep(e) => write!(f, "GGEP: {e}"),
            GnuError::Truncated { what, need, got } => {
                write!(f, "{what} needs {need} bytes here, only {got} remain")
            }
            GnuError::HitCountMismatch { declared, found } => write!(
                f,
                "QueryHit declares {declared} hit(s) but the payload holds {found}"
            ),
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
        if len > MAX_PAYLOAD {
            return Err(GnuError::PayloadTooLarge(len));
        }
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

/// One entry of a QueryHit's result set.
///
/// The draft's layout (§2.4.5): 0-3 file index, 4-7 file size, 8- NUL-terminated name,
/// then an extensions block terminated by a SECOND null — so an entry with no extensions
/// ends in two consecutive zero bytes. Consuming only one desynchronises the set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultEntry {
    /// The responder's handle for this file, echoed back in a Push.
    pub index: u32,
    /// The file's size in bytes.
    pub size: u32,
    /// The file name, without its terminator.
    pub name: String,
    /// The extensions block (HUGE / GGEP / plain-text metadata), NULs excluded.
    pub extensions: Option<Vec<u8>>,
}

impl ResultEntry {
    /// Parse one entry starting at `buf[0]`, returning the entry and the bytes consumed.
    ///
    /// The second null is part of the entry, not a separator, which is why the consumed
    /// count is returned: the caller must advance past both.
    fn parse(buf: &[u8]) -> Result<(ResultEntry, usize), GnuError> {
        if buf.len() < 8 {
            return Err(GnuError::Truncated {
                what: "QueryHit result entry header",
                need: 8,
                got: buf.len(),
            });
        }
        let index = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let size = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let rest = &buf[8..];
        let name_end = rest
            .iter()
            .position(|b| *b == 0)
            .ok_or(GnuError::MissingNul)?;
        let name = std::str::from_utf8(&rest[..name_end])
            .map_err(|_| GnuError::NotUtf8)?
            .to_string();
        let after_name = &rest[name_end + 1..];
        // The extensions block runs to its own terminator.
        let ext_end = after_name
            .iter()
            .position(|b| *b == 0)
            .ok_or(GnuError::MissingNul)?;
        let extensions = if ext_end == 0 {
            None
        } else {
            Some(after_name[..ext_end].to_vec())
        };
        let consumed = 8 + name_end + 1 + ext_end + 1;
        Ok((
            ResultEntry {
                index,
                size,
                name,
                extensions,
            },
            consumed,
        ))
    }

    /// Serialise one entry, writing BOTH terminators.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(10 + self.name.len());
        out.extend_from_slice(&self.index.to_le_bytes());
        out.extend_from_slice(&self.size.to_le_bytes());
        out.extend_from_slice(self.name.as_bytes());
        out.push(0);
        if let Some(ext) = &self.extensions {
            out.extend_from_slice(ext);
        }
        out.push(0);
        out
    }
}

/// A QueryHit: the response to a Query (§2.4.5).
///
/// Byte order is genuinely mixed here and the draft says so: the port is little-endian
/// like the rest of the protocol, but the IP address is "in big-endian format". Reading
/// both the same way yields a plausible address on the reader's own machine and a wrong
/// one everywhere else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryHit {
    /// Port the responder accepts HTTP file requests on (little-endian, bytes 1-2).
    pub port: u16,
    /// Responder's address as the four bytes appear on the wire — already in human order,
    /// because the draft specifies big-endian (bytes 3-6).
    pub ip: [u8; 4],
    /// Responder's speed in kB/s (bytes 7-10).
    pub speed: u32,
    /// The result set (byte 11 onward).
    pub results: Vec<ResultEntry>,
    /// The RECOMMENDED trailer between the result set and the servent identifier, when one
    /// is present. §2.2.6 names the position; Appendix A.1 names the block EQHD and gives its
    /// layout, which [`eqhd`] implements.
    pub eqhd: Option<Eqhd>,
    /// The 16-byte servent identifier that always ends the message.
    pub servent_id: [u8; 16],
}

impl QueryHit {
    /// Parse a QueryHit payload.
    pub fn parse(payload: &[u8]) -> Result<QueryHit, GnuError> {
        // 1 count + 2 port + 4 ip + 4 speed = 11 fixed bytes, plus a 16-byte servent id.
        const FIXED: usize = 11;
        const SID: usize = 16;
        if payload.len() < FIXED + SID {
            return Err(GnuError::Truncated {
                what: "QueryHit",
                need: FIXED + SID,
                got: payload.len(),
            });
        }
        let declared = payload[0] as usize;
        let port = u16::from_le_bytes([payload[1], payload[2]]);
        let ip = [payload[3], payload[4], payload[5], payload[6]];
        let speed = u32::from_le_bytes([payload[7], payload[8], payload[9], payload[10]]);

        let mut servent_id = [0u8; SID];
        servent_id.copy_from_slice(&payload[payload.len() - SID..]);

        let body = &payload[FIXED..payload.len() - SID];
        let mut results = Vec::with_capacity(declared);
        let mut pos = 0usize;
        // The count decides where the result set ends. Walking to the end of the body instead
        // reads an EQHD trailer as one more entry, and every real servent that sets a flag
        // writes one.
        while results.len() < declared {
            if pos >= body.len() {
                return Err(GnuError::HitCountMismatch {
                    declared,
                    found: results.len(),
                });
            }
            let (entry, used) = ResultEntry::parse(&body[pos..])?;
            if used == 0 {
                break;
            }
            results.push(entry);
            pos += used;
        }

        if results.len() != declared {
            return Err(GnuError::HitCountMismatch {
                declared,
                found: results.len(),
            });
        }

        // Whatever is left is the trailer. Anything else is a malformed message, and the
        // error names EQHD so the difference is visible.
        let eqhd = if pos < body.len() {
            Some(Eqhd::parse(&body[pos..])?)
        } else {
            None
        };

        Ok(QueryHit {
            port,
            ip,
            speed,
            results,
            eqhd,
            servent_id,
        })
    }

    /// Serialise the payload, deriving the hit count from the result set.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(11 + 16);
        out.push(self.results.len() as u8);
        out.extend_from_slice(&self.port.to_le_bytes());
        out.extend_from_slice(&self.ip); // big-endian on the wire, stored as bytes
        out.extend_from_slice(&self.speed.to_le_bytes());
        for r in &self.results {
            out.extend_from_slice(&r.encode());
        }
        if let Some(e) = &self.eqhd {
            out.extend_from_slice(&e.encode());
        }
        out.extend_from_slice(&self.servent_id);
        out
    }
}

/// A Push: asks a firewalled servent to open a connection back to us (§2.4.6).
///
/// 0-15 servent id, 16-19 file index, 20-23 IP (**big-endian**), 24-25 port, 26- optional
/// GGEP. The address fields are the *recipient's* target, not the sender's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Push {
    /// The servent being asked to push, copied from its QueryHit.
    pub servent_id: [u8; 16],
    /// Which of its files, from the QueryHit's result set.
    pub file_index: u32,
    /// The address it should connect back to, in human order (big-endian on the wire).
    pub ip: [u8; 4],
    /// The port it should connect back to.
    pub port: u16,
    /// An optional GGEP block from byte 26 onward.
    pub ggep: Option<Vec<u8>>,
}

impl Push {
    /// The fixed part of a Push, in bytes.
    pub const FIXED: usize = 26;

    /// Parse a Push payload.
    pub fn parse(payload: &[u8]) -> Result<Push, GnuError> {
        if payload.len() < Self::FIXED {
            return Err(GnuError::WrongSize {
                what: "Push",
                want: Self::FIXED,
                got: payload.len(),
            });
        }
        let mut servent_id = [0u8; 16];
        servent_id.copy_from_slice(&payload[..16]);
        let file_index = u32::from_le_bytes([payload[16], payload[17], payload[18], payload[19]]);
        let ip = [payload[20], payload[21], payload[22], payload[23]];
        let port = u16::from_le_bytes([payload[24], payload[25]]);
        let ggep = if payload.len() > Self::FIXED {
            Some(payload[Self::FIXED..].to_vec())
        } else {
            None
        };
        Ok(Push {
            servent_id,
            file_index,
            ip,
            port,
            ggep,
        })
    }

    /// Serialise the payload.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::FIXED);
        out.extend_from_slice(&self.servent_id);
        out.extend_from_slice(&self.file_index.to_le_bytes());
        out.extend_from_slice(&self.ip);
        out.extend_from_slice(&self.port.to_le_bytes());
        if let Some(g) = &self.ggep {
            out.extend_from_slice(g);
        }
        out
    }
}

/// A Bye: an optional notice before disconnecting (§2.4.? / Bye).
///
/// A 2-byte status code followed by a NUL-terminated description. `1xx` is informational,
/// `2xx` is a graceful shutdown, `4xx` a client error, `5xx` a server error — the same
/// families as HTTP, which the draft borrows deliberately.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bye {
    /// The status code.
    pub code: u16,
    /// The human-readable description, without its terminator.
    pub description: String,
}

impl Bye {
    /// Parse a Bye payload.
    pub fn parse(payload: &[u8]) -> Result<Bye, GnuError> {
        if payload.len() < 2 {
            return Err(GnuError::Truncated {
                what: "Bye code",
                need: 2,
                got: payload.len(),
            });
        }
        let code = u16::from_le_bytes([payload[0], payload[1]]);
        let rest = &payload[2..];
        let end = rest.iter().position(|b| *b == 0).ok_or(GnuError::MissingNul)?;
        let description = std::str::from_utf8(&rest[..end])
            .map_err(|_| GnuError::NotUtf8)?
            .to_string();
        Ok(Bye { code, description })
    }

    /// Serialise the payload, writing the terminator.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(3 + self.description.len());
        out.extend_from_slice(&self.code.to_le_bytes());
        out.extend_from_slice(self.description.as_bytes());
        out.push(0);
        out
    }
}

/// A parsed descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Descriptor {
    Ping,
    Pong(Pong),
    Query(Query),
    QueryHit(QueryHit),
    Push(Push),
    Bye(Bye),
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
            kind::QUERY_HIT => Ok(Descriptor::QueryHit(QueryHit::parse(payload)?)),
            kind::PUSH => Ok(Descriptor::Push(Push::parse(payload)?)),
            kind::BYE => Ok(Descriptor::Bye(Bye::parse(payload)?)),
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
            Descriptor::QueryHit(_) => kind::QUERY_HIT,
            Descriptor::Push(_) => kind::PUSH,
            Descriptor::Bye(_) => kind::BYE,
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
            Descriptor::QueryHit(h) => h.encode(),
            Descriptor::Push(p) => p.encode(),
            Descriptor::Bye(b) => b.encode(),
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
