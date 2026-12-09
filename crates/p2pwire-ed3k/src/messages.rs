//! §5.5 `Hello` and §5.6 `Error`: the first two protobuf messages on `ed3k/1`.
//!
//! Hand-rolled rather than `prost`-generated, for two reasons: the crate has no protobuf
//! dependency, and every rule below is a *reading* rule the spec states in prose (§5.5's
//! "at most 64 bytes", "a `nat` above 3 reads as 0", "a receiver ignores capability bits
//! this version reserves") that a generated parser would not enforce.
//!
//! The oracle for the encoding is `protoc` itself (§0: `proto/ed3k.proto` is normative);
//! `tests/hello_against_protoc.rs` pins its bytes.

use crate::frame::read_varint;

/// The longest `agent` or `nick` a `Hello` may carry (§5.5: "longer makes the `Hello` malformed").
pub const MAX_TEXT: usize = 64;

/// An IPv4 endpoint is `ip(4) ‖ port(2, big-endian)` (§5.4, §5.5).
pub const EP4_LEN: usize = 6;

/// An IPv6 endpoint is `ip(16) ‖ port(2)` (§5.4).
pub const EP6_LEN: usize = 18;

/// §9.2's classes, as `Hello.nat` carries them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Nat {
    /// 0, and where every value above 3 lands (§5.5: "A `nat` above 3 reads as 0").
    #[default]
    Unknown,
    /// 1: open.
    Open,
    /// 2: cone.
    Cone,
    /// 3: symmetric.
    Symmetric,
}

impl Nat {
    /// Read §5.5's rule: 0/1/2/3, anything else is `Unknown`.
    pub fn from_u32(n: u32) -> Nat {
        match n {
            1 => Nat::Open,
            2 => Nat::Cone,
            3 => Nat::Symmetric,
            _ => Nat::Unknown,
        }
    }

    /// The wire value.
    pub fn to_u32(self) -> u32 {
        match self {
            Nat::Unknown => 0,
            Nat::Open => 1,
            Nat::Cone => 2,
            Nat::Symmetric => 3,
        }
    }
}

/// §5.5's `Hello`, with absent fields at their proto3 defaults (§0).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Hello {
    /// Capability bits (§2). Reserved bits are preserved as received; a reader ignores them.
    pub caps: u64,
    /// `"eMuleQt 0.7.0"`-style agent string, at most [`MAX_TEXT`] bytes.
    pub agent: String,
    /// The endpoint as the peer sees us (§5.5). Its length is the peer's business.
    pub observed: Vec<u8>,
    /// My advertised IPv4 endpoint, [`EP4_LEN`] bytes when present (§5.5).
    pub ep4: Option<Vec<u8>>,
    /// My advertised IPv6 endpoint, [`EP6_LEN`] bytes when present.
    pub ep6: Option<Vec<u8>>,
    /// My class in the family of this connection (§9.2).
    pub nat: Nat,
    /// Nickname, at most [`MAX_TEXT`] bytes.
    pub nick: String,
    /// Highest zstd dictionary ID held (§5.3); 0 or absent = none.
    pub dict: u32,
}

/// Why a `Hello` is malformed (§5.5) or was not one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelloError {
    /// `agent` or `nick` longer than 64 bytes (§5.5).
    TextTooLong(usize),
    /// `ep4` is not 6 bytes, or `ep6` is not 18 (§5.4's layout rule, §0).
    BadEndpoint { len: usize, want: usize },
    /// The body does not parse as protobuf (§0: the message is malformed).
    Malformed,
}

impl Hello {
    /// Parse a `Hello` body (§5.5), applying §5.5's and §5.4's reading rules.
    ///
    /// Unknown fields are skipped, as proto3 requires (§0). Field 8 is "free: receivers
    /// ignore it" and 9 belongs to an extension not in version 1 — both are skipped by the
    /// same rule, and that is the whole of the requirement.
    pub fn decode(buf: &[u8]) -> Result<Hello, HelloError> {
        let mut h = Hello::default();
        let mut at = 0usize;

        while at < buf.len() {
            let (key, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
            at += n;
            let field = key >> 3;
            let wire = key & 7;

            match (field, wire) {
                // caps = 1, varint.
                (1, 0) => {
                    let (v, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
                    at += n;
                    h.caps = v;
                }
                // nat = 6, varint; values above 3 read as 0 (§5.5).
                (6, 0) => {
                    let (v, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
                    at += n;
                    h.nat = Nat::from_u32(v as u32);
                }
                // dict = 10, varint.
                (10, 0) => {
                    let (v, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
                    at += n;
                    h.dict = v as u32;
                }
                // agent = 2, nick = 7: length-delimited text, 64 bytes at most.
                (2, 2) | (7, 2) => {
                    let (bytes, n) = take_len(buf, at)?;
                    at += n;
                    if bytes.len() > MAX_TEXT {
                        return Err(HelloError::TextTooLong(bytes.len()));
                    }
                    let s = core::str::from_utf8(bytes).map_err(|_| HelloError::Malformed)?;
                    if field == 2 {
                        h.agent = s.to_owned();
                    } else {
                        h.nick = s.to_owned();
                    }
                }
                // observed = 3: any length.
                (3, 2) => {
                    let (bytes, n) = take_len(buf, at)?;
                    at += n;
                    h.observed = bytes.to_vec();
                }
                // ep4 = 4, ep6 = 5: fixed layouts (§5.4).
                (4, 2) | (5, 2) => {
                    let (bytes, n) = take_len(buf, at)?;
                    at += n;
                    let want = if field == 4 { EP4_LEN } else { EP6_LEN };
                    if bytes.len() != want {
                        return Err(HelloError::BadEndpoint {
                            len: bytes.len(),
                            want,
                        });
                    }
                    if field == 4 {
                        h.ep4 = Some(bytes.to_vec());
                    } else {
                        h.ep6 = Some(bytes.to_vec());
                    }
                }
                _ => {
                    // Unknown or reserved field: skip it by wire type (§0).
                    at += skip(buf, at, wire)?;
                }
            }
        }

        Ok(h)
    }

    /// Serialise a `Hello` in ascending field order with default-valued fields left out
    /// (§0's canonical rule for messages that require it; proto3 writers normally do the same).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.caps != 0 {
            put_varint(1, self.caps, &mut out);
        }
        if !self.agent.is_empty() {
            put_bytes(2, self.agent.as_bytes(), &mut out);
        }
        if !self.observed.is_empty() {
            put_bytes(3, &self.observed, &mut out);
        }
        if let Some(ep) = &self.ep4 {
            put_bytes(4, ep, &mut out);
        }
        if let Some(ep) = &self.ep6 {
            put_bytes(5, ep, &mut out);
        }
        if self.nat != Nat::Unknown {
            put_varint(6, u64::from(self.nat.to_u32()), &mut out);
        }
        if !self.nick.is_empty() {
            put_bytes(7, self.nick.as_bytes(), &mut out);
        }
        if self.dict != 0 {
            put_varint(10, u64::from(self.dict), &mut out);
        }
        out
    }
}

/// §5.6's error codes. Code 6 was `NOT_RESPONSIBLE` and is `reserved`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ErrorCode {
    /// 0, and where every unknown value lands (§5.6: "Unknown codes read as `UNKNOWN`").
    #[default]
    Unknown,
    /// 1: message type or option not handled.
    Unsupported,
    /// 2: a body that does not parse or breaks a size/layout rule.
    Malformed,
    /// 3: file not shared.
    NotFound,
    /// 4: queue full, store full, no relay slot.
    Busy,
    /// 5: banned, filtered, not allowed.
    Denied,
}

impl ErrorCode {
    /// Read §5.6's rule: known codes keep their meaning, everything else is `Unknown`.
    pub fn from_u32(n: u32) -> ErrorCode {
        match n {
            1 => ErrorCode::Unsupported,
            2 => ErrorCode::Malformed,
            3 => ErrorCode::NotFound,
            4 => ErrorCode::Busy,
            5 => ErrorCode::Denied,
            _ => ErrorCode::Unknown,
        }
    }

    /// The wire value.
    pub fn to_u32(self) -> u32 {
        match self {
            ErrorCode::Unknown => 0,
            ErrorCode::Unsupported => 1,
            ErrorCode::Malformed => 2,
            ErrorCode::NotFound => 3,
            ErrorCode::Busy => 4,
            ErrorCode::Denied => 5,
        }
    }
}

/// The longest `retry_after` a receiver honours: 24 h (§5.6).
pub const MAX_RETRY_AFTER: u32 = 24 * 60 * 60;

/// §5.6's `Error`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WireError {
    /// The code; unknown values read as [`ErrorCode::Unknown`].
    pub code: ErrorCode,
    /// Seconds, a hint; 0 = no hint. Clamped to [`MAX_RETRY_AFTER`] on read (§5.6).
    pub retry_after: u32,
}

impl WireError {
    /// Parse an `Error` body (§5.6), clamping `retry_after` to 24 h.
    pub fn decode(buf: &[u8]) -> Result<WireError, HelloError> {
        let mut e = WireError::default();
        let mut at = 0usize;

        while at < buf.len() {
            let (key, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
            at += n;
            let field = key >> 3;
            let wire = key & 7;

            match (field, wire) {
                (1, 0) => {
                    let (v, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
                    at += n;
                    e.code = ErrorCode::from_u32(v as u32);
                }
                (2, 0) => {
                    let (v, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
                    at += n;
                    e.retry_after = (v as u32).min(MAX_RETRY_AFTER);
                }
                _ => {
                    at += skip(buf, at, wire)?;
                }
            }
        }

        Ok(e)
    }

    /// Serialise an `Error`, leaving default values out.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.code != ErrorCode::Unknown {
            put_varint(1, u64::from(self.code.to_u32()), &mut out);
        }
        if self.retry_after != 0 {
            put_varint(2, u64::from(self.retry_after), &mut out);
        }
        out
    }
}

/// Read a length-delimited field's payload, returning it and the bytes consumed (varint + body).
pub(crate) fn take_len(buf: &[u8], at: usize) -> Result<(&[u8], usize), HelloError> {
    let (len, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
    let len = len as usize;
    let start = at + n;
    let end = start.checked_add(len).ok_or(HelloError::Malformed)?;
    let body = buf.get(start..end).ok_or(HelloError::Malformed)?;
    Ok((body, n + len))
}

/// Skip a field of the given wire type, returning the bytes to advance past (§0's proto3 decoding).
pub(crate) fn skip(buf: &[u8], at: usize, wire: u64) -> Result<usize, HelloError> {
    match wire {
        0 => {
            let (_, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
            Ok(n)
        }
        1 => {
            let end = at.checked_add(8).ok_or(HelloError::Malformed)?;
            if buf.len() < end {
                return Err(HelloError::Malformed);
            }
            Ok(8)
        }
        2 => {
            let (len, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
            let end = at
                .checked_add(n)
                .and_then(|v| v.checked_add(len as usize))
                .ok_or(HelloError::Malformed)?;
            if buf.len() < end {
                return Err(HelloError::Malformed);
            }
            Ok(n + len as usize)
        }
        5 => {
            let end = at.checked_add(4).ok_or(HelloError::Malformed)?;
            if buf.len() < end {
                return Err(HelloError::Malformed);
            }
            Ok(4)
        }
        _ => Err(HelloError::Malformed),
    }
}

fn put_varint(field: u64, value: u64, out: &mut Vec<u8>) {
    put_key((field << 3) | 0, out);
    put_key(value, out);
}

fn put_bytes(field: u64, value: &[u8], out: &mut Vec<u8>) {
    put_key((field << 3) | 2, out);
    put_key(value.len() as u64, out);
    out.extend_from_slice(value);
}

pub(crate) fn put_key(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// Write a raw varint. Split out so the §5.4 module shares one encoder.
pub(crate) fn put_raw(v: u64, out: &mut Vec<u8>) {
    put_key(v, out);
}
