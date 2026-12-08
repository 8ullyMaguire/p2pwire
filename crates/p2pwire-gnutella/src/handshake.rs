//! The Gnutella handshake: `GNUTELLA CONNECT/` or `GNUTELLA/0.6`, headers, blank line.
//!
//! Sources: `parse_major_minor` (`src/lib/parse.c:375`), `header_append`
//! (`src/lib/header.c:477`), `get_protocol_version` and `header_get` in
//! `src/core/nodes.c`, and the two format strings that emit the lines — the request at
//! `src/core/nodes.c:10187`, the `200 OK` replies at `:7276`.
//!
//! ## The rules, and where each comes from
//!
//! * A blank line ends the block; nothing else does.
//! * A line whose first byte is a space continues the previous field: its leading spaces
//!   are stripped and it is appended after **one** space.
//! * A repeated field is comma-joined with `", "` — `add_header` does this "according to
//!   RFC2616", so the second value does not overwrite the first.
//! * Field lookup is case-insensitive: the table is created with `ascii_strcase_hash`
//!   and `ascii_strcase_eq`.
//! * A version that cannot be parsed is **0.4**, not an error: `get_protocol_version`
//!   warns and carries on, because the 0.4 handshake has no version at all and a servent
//!   must still talk to it.
//! * Anything after the version on the start line is ignored: `parse_major_minor` reports
//!   where it stopped and `get_protocol_version` never looks.

use crate::GnuError;

/// The maximum number of header lines a block may hold, from `HEAD_MAX_LINES`.
pub const MAX_HEADER_LINES: usize = 128;

/// The version a peer is assumed to speak when its start line is not parseable.
pub const FALLBACK_VERSION: (u16, u16) = (0, 4);

/// Ordered, case-insensitive-insensitive header fields.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Headers {
    fields: Vec<(String, String)>,
}

impl Headers {
    /// An empty set.
    pub fn new() -> Headers {
        Headers::default()
    }

    /// Add a field, comma-joining an existing one as `add_header` does.
    pub fn insert(&mut self, name: &str, value: &str) {
        for (existing, v) in self.fields.iter_mut() {
            if existing.eq_ignore_ascii_case(name) {
                v.push_str(", ");
                v.push_str(value);
                return;
            }
        }
        self.fields.push((name.to_string(), value.to_string()));
    }

    /// Look a field up without regard to case.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// The fields in the order they appeared.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.fields.iter().map(|(n, v)| (n.as_str(), v.as_str()))
    }

    /// How many distinct fields there are.
    pub fn len(&self) -> usize {
        self.fields.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }

    /// Append text to the most recently added field, which is what a continuation does.
    fn continue_last(&mut self, text: &str) -> Result<(), GnuError> {
        let Some((_, v)) = self.fields.last_mut() else {
            return Err(GnuError::UnexpectedContinuation);
        };
        if !text.is_empty() {
            v.push(' ');
            v.push_str(text);
        }
        Ok(())
    }
}

/// The first line of a handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Start {
    /// `GNUTELLA CONNECT/<major>.<minor>` — a servent asking for a connection.
    Connect {
        /// Major version.
        major: u16,
        /// Minor version.
        minor: u16,
    },
    /// `GNUTELLA/<major>.<minor> <code> <reason>` — the answer.
    Response {
        /// Major version.
        major: u16,
        /// Minor version.
        minor: u16,
        /// The three-digit status code.
        code: u16,
        /// Whatever followed the code, verbatim, spaces included.
        reason: String,
    },
}

/// A complete handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handshake {
    /// The start line.
    pub start: Start,
    /// The header fields.
    pub headers: Headers,
}

/// The result of trying to read a handshake from a buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    /// A whole block, and how many bytes it took.
    Complete(Handshake, usize),
    /// The buffer ends inside the block; read more and try again.
    Incomplete,
}

impl Handshake {
    /// A `CONNECT` request for the given version.
    pub fn connect(major: u16, minor: u16) -> Handshake {
        Handshake {
            start: Start::Connect { major, minor },
            headers: Headers::new(),
        }
    }

    /// A response with a code and a reason.
    pub fn response(major: u16, minor: u16, code: u16, reason: &str) -> Handshake {
        Handshake {
            start: Start::Response {
                major,
                minor,
                code,
                reason: reason.to_string(),
            },
            headers: Headers::new(),
        }
    }

    /// Read a handshake from the front of `buf`.
    pub fn parse(buf: &[u8]) -> Result<Parsed, GnuError> {
        let Some((line, mut at)) = take_line(buf, 0)? else {
            return Ok(Parsed::Incomplete);
        };
        let start = parse_start(line)?;
        let mut headers = Headers::new();
        let mut lines = 0usize;

        loop {
            let Some((line, next)) = take_line(buf, at)? else {
                return Ok(Parsed::Incomplete);
            };
            at = next;
            if line.is_empty() {
                return Ok(Parsed::Complete(
                    Handshake { start, headers },
                    at,
                ));
            }
            lines += 1;
            if lines > MAX_HEADER_LINES {
                return Err(GnuError::TooManyHeaders(lines));
            }
            if line[0] == b' ' || line[0] == b'\t' {
                let text = String::from_utf8_lossy(trim_start(&line[1..])).into_owned();
                headers.continue_last(&text)?;
                continue;
            }
            let Some(colon) = line.iter().position(|&b| b == b':') else {
                return Err(GnuError::BadHeader(String::from_utf8_lossy(line).into_owned()));
            };
            if colon == 0 {
                return Err(GnuError::BadHeader(String::from_utf8_lossy(line).into_owned()));
            }
            let name = String::from_utf8_lossy(trim_end(&line[..colon])).into_owned();
            let value = String::from_utf8_lossy(trim_start(&line[colon + 1..])).into_owned();
            headers.insert(&name, &value);
        }
    }

    /// Render the handshake, headers, and the closing blank line.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match &self.start {
            Start::Connect { major, minor } => {
                out.extend_from_slice(format!("GNUTELLA CONNECT/{major}.{minor}\r\n").as_bytes());
            }
            Start::Response {
                major,
                minor,
                code,
                reason,
            } => {
                if reason.is_empty() {
                    out.extend_from_slice(format!("GNUTELLA/{major}.{minor} {code}\r\n").as_bytes());
                } else {
                    out.extend_from_slice(
                        format!("GNUTELLA/{major}.{minor} {code} {reason}\r\n").as_bytes(),
                    );
                }
            }
        }
        for (name, value) in self.headers.iter() {
            out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
        out.extend_from_slice(b"\r\n");
        out
    }
}

/// Take one line ending in `\r\n` or `\n`, returning it without its terminator.
fn take_line(buf: &[u8], from: usize) -> Result<Option<(&[u8], usize)>, GnuError> {
    let rest = &buf[from..];
    let Some(nl) = rest.iter().position(|&b| b == b'\n') else {
        return Ok(None);
    };
    let mut end = nl;
    if end > 0 && rest[end - 1] == b'\r' {
        end -= 1;
    }
    Ok(Some((&rest[..end], from + nl + 1)))
}

/// Parse `major.minor` from the front of `s`, ignoring whatever follows.
fn version(s: &[u8]) -> Option<(u16, u16)> {
    let dot = s.iter().position(|&b| b == b'.')?;
    let major: u16 = std::str::from_utf8(&s[..dot]).ok()?.parse().ok()?;
    let mut i = dot + 1;
    let start = i;
    while i < s.len() && s[i].is_ascii_digit() {
        i += 1;
    }
    if i == start {
        return None;
    }
    let minor: u16 = std::str::from_utf8(&s[start..i]).ok()?.parse().ok()?;
    Some((major, minor))
}

fn parse_start(line: &[u8]) -> Result<Start, GnuError> {
    const CONNECT: &[u8] = b"GNUTELLA CONNECT/";
    const ANSWER: &[u8] = b"GNUTELLA/";

    if let Some(rest) = line.strip_prefix(CONNECT) {
        // `get_protocol_version`: an unparsable version is 0.4, not a refusal.
        let (major, minor) = version(rest).unwrap_or(FALLBACK_VERSION);
        return Ok(Start::Connect { major, minor });
    }
    if let Some(rest) = line.strip_prefix(ANSWER) {
        let (major, minor) = version(rest).unwrap_or(FALLBACK_VERSION);
        let after = rest
            .iter()
            .position(|&b| b == b'.')
            .map(|d| {
                let mut i = d + 1;
                while i < rest.len() && rest[i].is_ascii_digit() {
                    i += 1;
                }
                i
            })
            .unwrap_or(rest.len());
        let tail = trim_start(&rest[after.min(rest.len())..]);
        let digits: Vec<u8> = tail.iter().copied().take_while(|b| b.is_ascii_digit()).collect();
        if digits.len() != 3 {
            return Err(GnuError::BadStartLine(
                String::from_utf8_lossy(line).into_owned(),
            ));
        }
        let code: u16 = std::str::from_utf8(&digits).unwrap().parse().unwrap();
        let reason = trim_start(&tail[3..]);
        return Ok(Start::Response {
            major,
            minor,
            code,
            reason: String::from_utf8_lossy(reason).into_owned(),
        });
    }
    Err(GnuError::BadStartLine(
        String::from_utf8_lossy(line).into_owned(),
    ))
}

fn trim_start(mut s: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = s.split_first() {
        if b != b' ' && b != b'\t' {
            break;
        }
        s = rest;
    }
    s
}

fn trim_end(mut s: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = s.split_last() {
        if b != b' ' && b != b'\t' {
            break;
        }
        s = rest;
    }
    s
}
