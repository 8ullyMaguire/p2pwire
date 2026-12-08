//! Canonical bencode, per BEP 3 and the conventions BEP 52 depends on.
//!
//! The decoder accepts exactly one spelling of every value. That is not pedantry:
//! a torrent's identity is the SHA-1/SHA-256 of a byte range, so if two spellings
//! of the same dictionary are both legal, two clients compute two info-hashes for
//! one file and neither can be told it is wrong.
//!
//! ```text
//! i<digits>e        integer, no leading zero, no "-0"
//! <len>:<bytes>     string, length has no leading zero
//! l<value>...e      list, order preserved
//! d<key><value>...e dictionary, keys sorted as raw bytes, each key once
//! ```
//!
//! The encoder emits only this form, so `decode(encode(v)) == v` and
//! `encode(decode(b)) == b` for canonical `b`.

use std::fmt;

/// A bencoded value.
///
/// Dictionaries are kept as an ordered `Vec` of pairs rather than a map because
/// the wire order is part of the format: the decoder proves it is sorted, and the
/// encoder re-sorts. A `HashMap` would throw that ordering away and make the
/// round-trip test meaningless.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Int(i64),
    /// Byte strings. Bencode has no text type — a name is bytes, and forcing it
    /// through `String` rejects torrents with non-UTF-8 file names.
    Bytes(Vec<u8>),
    List(Vec<Value>),
    /// Keys sorted as raw bytes, each appearing once.
    Dict(Vec<(Vec<u8>, Value)>),
}

/// Why a byte string is not canonical bencode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// Input ended in the middle of a value.
    UnexpectedEnd,
    /// A byte that cannot start a value.
    UnexpectedByte(u8),
    /// `i…e` with an empty body or a stray character.
    MalformedInteger,
    /// A digit run with no `:`.
    MalformedLength,
    /// `i03e`, `i00e`, `i-05e`.
    NonCanonicalInteger,
    /// `i-0e` — negative zero has one spelling and it is not this.
    NegativeZero,
    /// `03:abc` — the length has a leading zero.
    NonCanonicalLength,
    /// The integer does not fit in `i64`.
    IntegerOverflow,
    /// The string length does not fit in `usize`.
    LengthOverflow,
    /// Two adjacent dictionary keys are out of raw-byte order.
    UnsortedKeys,
    /// The same dictionary key twice.
    DuplicateKey(Vec<u8>),
    /// Bytes after the value.
    TrailingBytes(usize),
    /// More nesting than [`MAX_DEPTH`].
    TooDeep,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::UnexpectedEnd => write!(f, "input ended mid-value"),
            DecodeError::UnexpectedByte(b) => {
                write!(f, "byte {b:#04x} cannot start a value")
            }
            DecodeError::MalformedInteger => write!(f, "malformed integer"),
            DecodeError::MalformedLength => write!(f, "malformed string length"),
            DecodeError::NonCanonicalInteger => {
                write!(f, "integer has a leading zero or is otherwise non-canonical")
            }
            DecodeError::NegativeZero => write!(f, "negative zero is not canonical"),
            DecodeError::NonCanonicalLength => write!(f, "string length has a leading zero"),
            DecodeError::IntegerOverflow => write!(f, "integer does not fit in i64"),
            DecodeError::LengthOverflow => write!(f, "string length does not fit in usize"),
            DecodeError::UnsortedKeys => write!(f, "dictionary keys are not in raw-byte order"),
            DecodeError::DuplicateKey(k) => {
                write!(f, "duplicate dictionary key {:?}", String::from_utf8_lossy(k))
            }
            DecodeError::TrailingBytes(n) => write!(f, "{n} trailing byte(s) after the value"),
            DecodeError::TooDeep => write!(f, "nesting deeper than {MAX_DEPTH}"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// The deepest list/dict nesting this decoder will follow.
///
/// A recursive-descent parser with no bound is a stack-overflow denial of service:
/// 10,000 nested `l` bytes is four characters per level of input and unbounded
/// stack. 256 is far past any real torrent (the deepest legitimate structure is a
/// few levels: info → files → a file dict → a list of strings).
pub const MAX_DEPTH: usize = 256;

/// Decode one value, requiring that it consumes the whole input.
pub fn decode(buf: &[u8]) -> Result<Value, DecodeError> {
    let (v, used) = decode_one(buf)?;
    if used != buf.len() {
        return Err(DecodeError::TrailingBytes(buf.len() - used));
    }
    Ok(v)
}

/// Decode one value from the front of `buf`, returning it and the bytes consumed.
pub fn decode_one(buf: &[u8]) -> Result<(Value, usize), DecodeError> {
    let mut p = Parser { buf, at: 0, depth: 0 };
    let v = p.value()?;
    Ok((v, p.at))
}

struct Parser<'a> {
    buf: &'a [u8],
    at: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.buf.get(self.at).copied()
    }

    fn byte(&mut self) -> Result<u8, DecodeError> {
        let b = self.peek().ok_or(DecodeError::UnexpectedEnd)?;
        self.at += 1;
        Ok(b)
    }

    /// A run of ASCII digits followed by `:` — the length of a byte string.
    ///
    /// Enforces no leading zero and detects overflow, so the only accepted
    /// spelling of a length is the shortest one.
    fn string(&mut self, start: &[u8]) -> Result<Value, DecodeError> {
        let begin = self.at;
        while let Some(b) = self.peek() {
            if b == b':' {
                break;
            }
            if !b.is_ascii_digit() {
                return Err(DecodeError::MalformedLength);
            }
            self.at += 1;
        }
        if self.peek() != Some(b':') {
            return Err(DecodeError::UnexpectedEnd);
        }
        let digits = &start[begin..self.at];
        if digits.is_empty() {
            return Err(DecodeError::MalformedLength);
        }
        if digits.len() > 1 && digits[0] == b'0' {
            return Err(DecodeError::NonCanonicalLength);
        }
        self.at += 1; // the ':'
        let mut len: usize = 0;
        for &d in digits {
            len = len
                .checked_mul(10)
                .and_then(|n| n.checked_add((d - b'0') as usize))
                .ok_or(DecodeError::LengthOverflow)?;
        }
        let end = self.at.checked_add(len).ok_or(DecodeError::LengthOverflow)?;
        if end > self.buf.len() {
            return Err(DecodeError::UnexpectedEnd);
        }
        let out = self.buf[self.at..end].to_vec();
        self.at = end;
        Ok(Value::Bytes(out))
    }

    fn integer(&mut self) -> Result<Value, DecodeError> {
        let begin = self.at;
        while let Some(b) = self.peek() {
            if b == b'e' {
                break;
            }
            if !(b.is_ascii_digit() || b == b'-') {
                return Err(DecodeError::MalformedInteger);
            }
            self.at += 1;
        }
        if self.peek() != Some(b'e') {
            return Err(DecodeError::UnexpectedEnd);
        }
        let body = &self.buf[begin..self.at];
        self.at += 1; // the 'e'
        parse_int(body)
    }

    fn value(&mut self) -> Result<Value, DecodeError> {
        let start = self.buf;
        match self.byte()? {
            b'i' => self.integer(),
            b'l' => {
                self.enter()?;
                let mut items = Vec::new();
                loop {
                    match self.peek() {
                        None => return Err(DecodeError::UnexpectedEnd),
                        Some(b'e') => {
                            self.at += 1;
                            break;
                        }
                        Some(_) => items.push(self.value()?),
                    }
                }
                self.depth -= 1;
                Ok(Value::List(items))
            }
            b'd' => {
                self.enter()?;
                let mut pairs: Vec<(Vec<u8>, Value)> = Vec::new();
                loop {
                    match self.peek() {
                        None => return Err(DecodeError::UnexpectedEnd),
                        Some(b'e') => {
                            self.at += 1;
                            break;
                        }
                        Some(_) => {
                            let key = match self.value()? {
                                Value::Bytes(k) => k,
                                _ => return Err(DecodeError::MalformedLength),
                            };
                            // keys must be strings, and the raw bytes must be
                            // strictly increasing: sorted, and no duplicate.
                            if let Some((prev, _)) = pairs.last() {
                                match prev.as_slice().cmp(&key) {
                                    std::cmp::Ordering::Greater => {
                                        return Err(DecodeError::UnsortedKeys)
                                    }
                                    std::cmp::Ordering::Equal => {
                                        return Err(DecodeError::DuplicateKey(key))
                                    }
                                    std::cmp::Ordering::Less => {}
                                }
                            }
                            let v = self.value()?;
                            pairs.push((key, v));
                        }
                    }
                }
                self.depth -= 1;
                Ok(Value::Dict(pairs))
            }
            b'0'..=b'9' => {
                self.at -= 1;
                self.string(start)
            }
            other => Err(DecodeError::UnexpectedByte(other)),
        }
    }

    fn enter(&mut self) -> Result<(), DecodeError> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(DecodeError::TooDeep);
        }
        Ok(())
    }
}

/// `-?\d+`, no leading zero, not `-0`, fitting in `i64`.
fn parse_int(body: &[u8]) -> Result<Value, DecodeError> {
    if body.is_empty() {
        return Err(DecodeError::MalformedInteger);
    }
    let (neg, digits) = match body[0] {
        b'-' => (true, &body[1..]),
        _ => (false, body),
    };
    if digits.is_empty() || !digits.iter().all(|b| b.is_ascii_digit()) {
        return Err(DecodeError::MalformedInteger);
    }
    if digits.len() > 1 && digits[0] == b'0' {
        return Err(DecodeError::NonCanonicalInteger);
    }
    if neg && digits == b"0" {
        return Err(DecodeError::NegativeZero);
    }

    // Accumulate as a negative magnitude so i64::MIN is representable.
    let mut acc: i64 = 0;
    for &d in digits {
        let digit = (d - b'0') as i64;
        acc = acc
            .checked_mul(10)
            .and_then(|n| n.checked_sub(digit))
            .ok_or(DecodeError::IntegerOverflow)?;
    }
    if !neg {
        acc = acc.checked_neg().ok_or(DecodeError::IntegerOverflow)?;
    }
    Ok(Value::Int(acc))
}

/// Encode a value in canonical form: dictionary keys sorted as raw bytes, every
/// integer in its shortest spelling, every string length in its shortest.
///
/// Returns bytes rather than writing to a `Write` because a torrent's info-hash is
/// the hash of exactly these bytes and a caller wants them as one buffer.
pub fn encode(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    write_value(v, &mut out);
    out
}

fn write_value(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Int(n) => {
            out.push(b'i');
            out.extend_from_slice(n.to_string().as_bytes());
            out.push(b'e');
        }
        Value::Bytes(b) => {
            out.extend_from_slice(b.len().to_string().as_bytes());
            out.push(b':');
            out.extend_from_slice(b);
        }
        Value::List(items) => {
            out.push(b'l');
            for item in items {
                write_value(item, out);
            }
            out.push(b'e');
        }
        Value::Dict(pairs) => {
            out.push(b'd');
            // Sort a copy: the caller's order is not trusted, and a dict that
            // arrived backwards from a program should still serialise legally.
            let mut sorted: Vec<&(Vec<u8>, Value)> = pairs.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            for (k, val) in sorted {
                out.extend_from_slice(k.len().to_string().as_bytes());
                out.push(b':');
                out.extend_from_slice(k);
                write_value(val, out);
            }
            out.push(b'e');
        }
    }
}
