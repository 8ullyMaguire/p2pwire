//! NNTP: the Network News Transfer Protocol, RFC 3977.
//!
//! Usenet is the oldest large-scale file-sharing network still running, and binary posting is its
//! file-sharing face: a file is split into parts, each part posted as an article, and a client
//! reassembles the parts by article number within a newsgroup. What makes that work is the wire
//! protocol implemented here.
//!
//! # What is in scope
//!
//! Command framing (§3.1), response parsing (§3.2, §9.4), and multi-line data blocks including
//! dot-stuffing (§3.1.1). Those are the parts whose mistakes corrupt data silently.
//!
//! Out of scope, and recorded as such: the article format itself (RFC 5536/5537), the
//! authentication extension (RFC 4643), streaming (RFC 4644), compression (RFC 8054), and the
//! `OVER` field list beyond splitting fields on TAB.
//!
//! # The two limits, which are not the same number
//!
//! §3.1: a command line "MUST NOT exceed 512 octets, which includes the terminating CRLF pair".
//! The arguments "MUST NOT exceed 497 octets". 512 and 497 differ by 15, not by the length of the
//! keyword, so they are independent limits and both are enforced.

#![deny(missing_docs)]

use std::fmt;

/// §3.1: "Command lines MUST NOT exceed 512 octets, which includes the terminating CRLF pair."
pub const MAX_COMMAND_LINE: usize = 512;

/// §3.1: "The arguments MUST NOT exceed 497 octets."
pub const MAX_ARGUMENTS: usize = 497;

/// §3.1: "The initial line of the response MUST NOT exceed 512 octets".
pub const MAX_RESPONSE_LINE: usize = 512;

/// The termination octet, `.` (§3.1.1).
pub const TERMINATION_OCTET: u8 = b'.';

// ---------------------------------------------------------------------------
// errors
// ---------------------------------------------------------------------------

/// Why a command could not be framed or a response could not be parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NntpError {
    /// The assembled line would exceed [`MAX_COMMAND_LINE`].
    CommandLineTooLong,
    /// The arguments together exceed [`MAX_ARGUMENTS`].
    ArgumentTooLong,
    /// An argument was empty or contained space, TAB, CR, LF or NUL.
    InvalidArgument,
    /// The response did not begin with three digits.
    BadResponseCode,
    /// A multi-line response's block never reached its terminator.
    UnterminatedBlock,
    /// A block contained NUL, a bare LF or a bare CR (§3.1.1 rule 1).
    BlockContainsForbiddenOctet,
    /// The response's initial line exceeded [`MAX_RESPONSE_LINE`].
    ResponseLineTooLong,
}

impl fmt::Display for NntpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            NntpError::CommandLineTooLong => {
                "the command line would exceed 512 octets including CRLF (RFC 3977 3.1)"
            }
            NntpError::ArgumentTooLong => {
                "the arguments exceed 497 octets (RFC 3977 3.1)"
            }
            NntpError::InvalidArgument => {
                "an argument is empty or contains space, TAB, CR, LF or NUL (RFC 3977 3.1)"
            }
            NntpError::BadResponseCode => {
                "a response must begin with a three-digit status indicator (RFC 3977 3.2)"
            }
            NntpError::UnterminatedBlock => {
                "a multi-line block must end with a termination line (RFC 3977 3.1.1)"
            }
            NntpError::BlockContainsForbiddenOctet => {
                "a block may not contain NUL, bare LF or bare CR (RFC 3977 3.1.1 rule 1)"
            }
            NntpError::ResponseLineTooLong => {
                "the initial response line exceeds 512 octets (RFC 3977 3.1)"
            }
        };
        f.write_str(s)
    }
}

impl std::error::Error for NntpError {}

// ---------------------------------------------------------------------------
// commands
// ---------------------------------------------------------------------------

/// Is this octet legal inside a command keyword or an argument?
///
/// §3.1 separates keywords and arguments with space or TAB, and §3.2 forbids TAB, LF, CR and space
/// inside a string argument. NUL is excluded too: it cannot appear in a command at all and would
/// truncate on any C implementation along the path.
fn is_arg_octet(b: u8) -> bool {
    !matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0)
}

/// Build a command line: keyword, arguments separated by one space, terminated by CRLF.
///
/// The keyword's case is transmitted as given; §3.1 says the *server* must ignore case, which is
/// not permission for the client to rewrite it.
pub fn command(keyword: &[u8], args: &[&[u8]]) -> Result<Vec<u8>, NntpError> {
    if keyword.is_empty() || !keyword.iter().all(|b| is_arg_octet(*b)) {
        return Err(NntpError::InvalidArgument);
    }
    let mut total_args = 0usize;
    for a in args {
        if a.is_empty() || !a.iter().all(|b| is_arg_octet(*b)) {
            return Err(NntpError::InvalidArgument);
        }
        total_args += a.len();
    }
    if total_args > MAX_ARGUMENTS {
        return Err(NntpError::ArgumentTooLong);
    }

    let mut line = Vec::with_capacity(keyword.len() + total_args + args.len() + 2);
    line.extend_from_slice(keyword);
    for a in args {
        line.push(b' ');
        line.extend_from_slice(a);
    }
    line.extend_from_slice(b"\r\n");
    if line.len() > MAX_COMMAND_LINE {
        return Err(NntpError::CommandLineTooLong);
    }
    Ok(line)
}

// ---------------------------------------------------------------------------
// responses
// ---------------------------------------------------------------------------

/// Whether a response carries a multi-line data block.
///
/// The caller supplies this because **the code alone cannot tell you**: §3.2 makes 211 the
/// documented exception that is single-line for `GROUP` and multi-line for `LISTGROUP`, and a
/// block whose first line is a bare article number is byte-identical to a pipelined response that
/// happens to start with three digits. Inferring the shape from lookahead is therefore guessing;
/// a client knows which command it sent, so it says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// The response is its initial line only.
    SingleLine,
    /// The response is its initial line followed by a multi-line data block.
    MultiLine,
}

/// A parsed response: its code, its arguments, and its block if it had one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// The three-digit status indicator.
    pub code: u16,
    /// The space-separated arguments, in order, as raw octets.
    pub args: Vec<String>,
    /// The multi-line data block with dot-stuffing undone and the terminator removed, or `None`
    /// for a single-line response.
    pub block: Option<Vec<u8>>,
    /// How many octets of the input this response occupied.
    ///
    /// Load-bearing for pipelining (§3.5): a client may send several commands and then read the
    /// responses back to back, so a parser that does not report its own extent cannot be used on
    /// a buffer holding more than one response.
    pub consumed: usize,
}

impl Response {
    /// 1xx: informative (§3.2).
    pub fn is_informative(&self) -> bool {
        (100..200).contains(&self.code)
    }

    /// 2xx: the command completed ok (§3.2).
    pub fn is_ok(&self) -> bool {
        (200..300).contains(&self.code)
    }

    /// 3xx: the command was ok so far and the rest is to be sent (§3.2).
    pub fn needs_more(&self) -> bool {
        (300..400).contains(&self.code)
    }

    /// 4xx or 5xx: failure, by first digit alone (§3.2).
    pub fn is_failure(&self) -> bool {
        (400..600).contains(&self.code)
    }

    /// The article number, where the response carries one as its first argument.
    ///
    /// §3.2: numeric arguments "MUST be in base 10 (decimal) format and MAY have leading zeros".
    /// Parsing therefore has to tolerate the zeros rather than refuse the number.
    pub fn article_number(&self) -> Option<u64> {
        self.args.first().and_then(|a| a.parse::<u64>().ok())
    }
}

/// Does this block of bytes contain a NUL, a bare LF or a bare CR?
fn has_forbidden_octet(buf: &[u8]) -> bool {
    let mut i = 0;
    while i < buf.len() {
        match buf[i] {
            0 => return true,
            b'\r' => {
                // Only CRLF is legal, so a CR must be followed by LF.
                if buf.get(i + 1) != Some(&b'\n') {
                    return true;
                }
                i += 1;
            }
            b'\n' => return true, // reached a LF that was not preceded by CR
            _ => {}
        }
        i += 1;
    }
    false
}

/// Undo dot-stuffing for one line (§3.1.1 rule 5).
///
/// A line beginning with the termination octet followed by anything other than CRLF loses that
/// first octet. Applied to a whole block this is per-line, and a line that is exactly `.` is the
/// terminator, not content - so callers pass the block *without* its terminator.
pub fn unstuff(block: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(block.len());
    let mut at_line_start = true;
    let mut i = 0;
    while i < block.len() {
        let b = block[i];
        if at_line_start && b == TERMINATION_OCTET {
            // Drop this one octet. If a second termination octet follows, it is content and is
            // copied on the next iteration.
            i += 1;
            at_line_start = false;
            continue;
        }
        out.push(b);
        at_line_start = b == b'\n';
        i += 1;
    }
    out
}

/// Apply dot-stuffing to a block (§3.1.1 rule 3).
pub fn stuff(block: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(block.len());
    let mut at_line_start = true;
    for &b in block {
        if at_line_start && b == TERMINATION_OCTET {
            out.push(TERMINATION_OCTET);
        }
        out.push(b);
        at_line_start = b == b'\n';
    }
    out
}

/// Parse one response: the initial line, then a multi-line block when `shape` says there is one.
///
/// The shape must come from the caller. §3.2 makes 211 the documented exception that is
/// single-line for `GROUP` and multi-line for `LISTGROUP`, and a block whose first line is a
/// three-digit article number is byte-identical to a pipelined response. Guessing would make both
/// ambiguous; a client knows which command it sent.
pub fn parse_response(raw: &[u8], shape: Shape) -> Result<Response, NntpError> {
    // The initial line.
    let line_end = find_crlf(raw).ok_or(NntpError::BadResponseCode)?;
    if line_end + 2 > MAX_RESPONSE_LINE {
        return Err(NntpError::ResponseLineTooLong);
    }
    let line = &raw[..line_end];
    if line.len() < 3 || !line[..3].iter().all(|b| b.is_ascii_digit()) {
        return Err(NntpError::BadResponseCode);
    }
    let code: u16 = std::str::from_utf8(&line[..3])
        .map_err(|_| NntpError::BadResponseCode)?
        .parse()
        .map_err(|_| NntpError::BadResponseCode)?;
    let args: Vec<String> = line[3..]
        .split(|b| *b == b'\t' || *b == b' ')
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect();

    let mut pos = line_end + 2;
    if shape == Shape::SingleLine {
        return Ok(Response {
            code,
            args,
            block: None,
            consumed: pos,
        });
    }

    // A multi-line block: lines until a line that is exactly the termination octet.
    let block_start = pos;
    loop {
        if pos >= raw.len() {
            return Err(NntpError::UnterminatedBlock);
        }
        let end = match find_crlf(&raw[pos..]) {
            Some(e) => pos + e,
            None => return Err(NntpError::UnterminatedBlock),
        };
        let line = &raw[pos..end];
        pos = end + 2;
        if line == [TERMINATION_OCTET] {
            break;
        }
    }

    let block = &raw[block_start..pos];
    // Strip the terminator line ("." CRLF) to get the raw block body.
    let body = &block[..block.len() - 3];
    if has_forbidden_octet(body) {
        return Err(NntpError::BlockContainsForbiddenOctet);
    }
    Ok(Response {
        code,
        args,
        block: Some(unstuff(body)),
        consumed: pos,
    })
}

/// Parse one response and also report how many octets it occupied.
///
/// The pair `(Response, consumed)` is what a pipelining client needs; [`parse_response`] is the
/// same thing with the count already inside [`Response::consumed`].
pub fn parse_response_prefix(raw: &[u8], shape: Shape) -> Result<(Response, usize), NntpError> {
    let r = parse_response(raw, shape)?;
    let n = r.consumed;
    Ok((r, n))
}

/// Build a multi-line block: the body, dot-stuffed, then the terminating line.
///
/// §3.1.1 rule 4: a non-empty block "is always terminated with the five octets CRLF . CRLF". For
/// an empty block the terminator is the three octets `.` CRLF, because there is no last line to
/// supply the leading CRLF.
pub fn multiline_block(body: &[u8]) -> Result<Vec<u8>, NntpError> {
    if has_forbidden_octet(body) {
        return Err(NntpError::BlockContainsForbiddenOctet);
    }
    let mut out = stuff(body);
    out.extend_from_slice(b".\r\n");
    Ok(out)
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i + 1 < buf.len() {
        if buf[i] == b'\r' && buf[i + 1] == b'\n' {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_simple_command_and_response_round_trip() {
        assert_eq!(command(b"QUIT", &[]).unwrap(), b"QUIT\r\n");
        let r = parse_response(b"205 closing connection\r\n", Shape::SingleLine).unwrap();
        assert_eq!(r.code, 205);
        assert!(r.is_ok());
    }
}
