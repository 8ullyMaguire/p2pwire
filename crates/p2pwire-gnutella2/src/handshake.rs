//! The Gnutella2 handshake: three HTTP-style header blocks, the first two of which are
//! byte-compatible with Gnutella 0.6.
//!
//! ```text
//! initiator -> GNUTELLA CONNECT/0.6  headers...  <CRLF>
//! hub       -> GNUTELLA/0.6 200 OK   headers...  <CRLF>
//! initiator -> GNUTELLA/0.6 200 OK   headers...  <CRLF>
//! ```
//!
//! G2 is negotiated through the ordinary HTTP content-type exchange rather than a magic
//! string: the initiator advertises `Accept: application/x-gnutella2`, the responder
//! confirms with `Content-Type: application/x-gnutella2`, and the initiator repeats it.
//! **Both directions must be G2** — the spec is explicit that if bidirectional G2 was not
//! negotiated the connection must be closed, even though the negotiation mechanism itself
//! allows each direction to differ. `Decision::accept` enforces that.
//!
//! Node type is negotiated with two boolean headers whose values are case-insensitive:
//!
//! * `X-Hub` — whether the sender is currently a hub.
//! * `X-Hub-Needed` — whether the sender wants the *receiver* to be a hub. Sent in the
//!   first two blocks only, per the spec.
//!
//! Older nodes send `X-Ultrapeer`/`X-Ultrapeer-Needed` instead; the spec says to keep that
//! compatibility path for as long as the old nodes exist, so both names are read and the
//! modern spelling wins when both are present.

use std::collections::BTreeMap;

/// The G2 content type.
pub const CONTENT_TYPE: &str = "application/x-gnutella2";

/// Errors from a handshake block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeError {
    /// The block did not start with `GNUTELLA`.
    NotGnutella,
    /// The first line was not the expected shape.
    BadStartLine(String),
    /// A header line had no colon.
    BadHeader(String),
    /// A status line's code was not three digits.
    BadStatusCode(String),
    /// The block ended without the blank line that terminates it.
    Unterminated,
}

impl std::fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HandshakeError::NotGnutella => write!(f, "block does not start with GNUTELLA"),
            HandshakeError::BadStartLine(s) => write!(f, "bad start line: {s:?}"),
            HandshakeError::BadHeader(s) => write!(f, "header line has no colon: {s:?}"),
            HandshakeError::BadStatusCode(s) => write!(f, "status code is not three digits: {s:?}"),
            HandshakeError::Unterminated => write!(f, "block has no terminating blank line"),
        }
    }
}

impl std::error::Error for HandshakeError {}

/// Which of the three blocks this is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusKind {
    /// `GNUTELLA CONNECT/0.6` — the initiator's opening block.
    Connect,
    /// `GNUTELLA/0.6 NNN text` — a response.
    Response(u16),
}

/// One header block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub kind: StatusKind,
    /// Headers, keyed by lowercased name: HTTP header names are case-insensitive, and a
    /// case-sensitive map would silently miss `content-type` written by another client.
    pub headers: BTreeMap<String, String>,
}

/// A parsed error block: the status code matters, the text never does.
///
/// The spec: "only the HTTP-style error code should be interpreted by the software: any
/// descriptive text provided is for display purposes only and is not standardised."
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorLine {
    pub code: u16,
    pub text: String,
}

impl Block {
    /// A header by name, case-insensitively.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.headers.get(&name.to_ascii_lowercase()).map(|s| s.as_str())
    }

    /// A header parsed as a case-insensitive boolean, as `X-Hub` and `X-Hub-Needed` are.
    ///
    /// The spec: "Both headers contain a Boolean value, 'true' or 'false', case
    /// insensitive." Anything else is `None` rather than a guess.
    pub fn get_bool(&self, name: &str) -> Option<bool> {
        match self.get(name)?.trim().to_ascii_lowercase().as_str() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        }
    }

    /// `X-Hub`, falling back to the legacy `X-Ultrapeer` when the modern header is absent.
    ///
    /// The spec keeps the old spelling alive deliberately: "because X-Ultrapeer and
    /// X-Ultrapeer-Needed has been used on Gnutella2 for a long time, there should be some
    /// backward compatibility code to communicate with older nodes until they disappear."
    pub fn is_hub(&self) -> Option<bool> {
        self.get_bool("X-Hub").or_else(|| self.get_bool("X-Ultrapeer"))
    }

    /// `X-Hub-Needed`, falling back to `X-Ultrapeer-Needed`.
    pub fn needs_hub(&self) -> Option<bool> {
        self.get_bool("X-Hub-Needed")
            .or_else(|| self.get_bool("X-Ultrapeer-Needed"))
    }

    /// Whether this block offers to send G2: `Content-Type: application/x-gnutella2`.
    pub fn sends_g2(&self) -> bool {
        self.get("Content-Type")
            .map(|v| v.trim().eq_ignore_ascii_case(CONTENT_TYPE))
            .unwrap_or(false)
    }

    /// Whether this block is willing to receive G2: `Accept: application/x-gnutella2`.
    ///
    /// `Accept` is a comma-separated list, so a plain equality test is wrong — a peer that
    /// sends `Accept: application/x-gnutella, application/x-gnutella2` does accept G2.
    pub fn accepts_g2(&self) -> bool {
        self.get("Accept")
            .map(|v| {
                v.split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case(CONTENT_TYPE))
            })
            .unwrap_or(false)
    }

    /// Whether the block declares a compressed channel.
    pub fn deflates(&self) -> bool {
        self.get("Content-Encoding")
            .map(|v| v.trim().eq_ignore_ascii_case("deflate"))
            .unwrap_or(false)
    }

    /// Parse a block from the wire. Returns the block and the bytes consumed, including the
    /// terminating blank line.
    ///
    /// A block is `start-line CRLF (header CRLF)* CRLF`; `\n` alone is accepted as the line
    /// terminator because real clients are not uniform about it.
    pub fn parse(buf: &[u8]) -> Result<(Block, usize), HandshakeError> {
        let text = std::str::from_utf8(buf).map_err(|_| HandshakeError::NotGnutella)?;
        let mut headers = BTreeMap::new();
        let mut consumed = 0usize;
        let mut lines = text.split_inclusive('\n');

        let start = lines.next().ok_or(HandshakeError::Unterminated)?;
        consumed += start.len();
        let start = start.trim_end_matches(['\r', '\n']);
        if !start.starts_with("GNUTELLA") {
            return Err(HandshakeError::NotGnutella);
        }
        let kind = if let Some(rest) = start.strip_prefix("GNUTELLA CONNECT/") {
            let _version = rest.trim();
            StatusKind::Connect
        } else if let Some(rest) = start.strip_prefix("GNUTELLA/") {
            let after_version = rest
                .split_once(char::is_whitespace)
                .map(|(_, r)| r)
                .ok_or_else(|| HandshakeError::BadStartLine(start.to_string()))?;
            let code = after_version
                .split_whitespace()
                .next()
                .ok_or_else(|| HandshakeError::BadStartLine(start.to_string()))?;
            if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
                return Err(HandshakeError::BadStatusCode(code.to_string()));
            }
            StatusKind::Response(code.parse().map_err(|_| {
                HandshakeError::BadStatusCode(code.to_string())
            })?)
        } else {
            return Err(HandshakeError::BadStartLine(start.to_string()));
        };

        let mut terminated = false;
        for line in lines {
            consumed += line.len();
            let line = line.trim_end_matches(['\r', '\n']);
            if line.is_empty() {
                terminated = true;
                break;
            }
            let (name, value) = line
                .split_once(':')
                .ok_or_else(|| HandshakeError::BadHeader(line.to_string()))?;
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
        if !terminated {
            return Err(HandshakeError::Unterminated);
        }
        Ok((
            Block {
                kind,
                headers,
            },
            consumed,
        ))
    }

    /// Serialise with CRLF line endings.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = String::new();
        match self.kind {
            StatusKind::Connect => out.push_str("GNUTELLA CONNECT/0.6\r\n"),
            StatusKind::Response(code) => {
                out.push_str(&format!("GNUTELLA/0.6 {code} {}\r\n", default_reason(code)));
            }
        }
        for (k, v) in &self.headers {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
        out.push_str("\r\n");
        out.into_bytes()
    }
}

/// The canonical reason phrase for a status code. Only the code is normative, so this is
/// for readability; an unrecognised code gets an empty phrase rather than an invented one.
pub fn default_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        503 => "Service Unavailable",
        _ => "",
    }
}

/// The outcome of the three-block exchange, from the initiator's point of view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// The connection may proceed, with these negotiated encodings.
    Accept {
        /// Whether the initiator should deflate what it sends.
        send_deflate: bool,
        /// Whether the initiator should expect deflate on what it receives.
        recv_deflate: bool,
        /// Whether the initiating node must act as a leaf.
        leaf_only: bool,
    },
    /// The connection must be closed, with this status code.
    Reject(u16),
}

impl Decision {
    /// Decide from the hub's response and the initiator's own third block.
    ///
    /// The two rules that are easy to miss, both from the spec:
    ///
    /// 1. *"a receiving node must not accept Gnutella2 if the initiator did not advertise
    ///    support for it, and if at the end of the handshake, bidirectional Gnutella2 was
    ///    not negotiated, the connection should be terminated."* So one direction is not
    ///    enough — the response must both accept and send G2.
    /// 2. `X-Hub-Needed: False` from the hub means the initiator *must* be a leaf; the spec
    ///    gives `503 I have leaves, can't downgrade to leaf mode` as the refusal for a node
    ///    that cannot.
    pub fn accept(response: &Block, we_can_be_leaf: bool) -> Decision {
        if let StatusKind::Response(code) = response.kind {
            if code != 200 {
                return Decision::Reject(code);
            }
        } else {
            return Decision::Reject(503);
        }
        if !response.sends_g2() || !response.accepts_g2() {
            return Decision::Reject(503);
        }
        let leaf_only = response.needs_hub() == Some(false);
        if leaf_only && !we_can_be_leaf {
            return Decision::Reject(503);
        }
        Decision::Accept {
            send_deflate: response.deflates(),
            recv_deflate: response.get("Accept-Encoding")
                .map(|v| v.split(',').any(|p| p.trim().eq_ignore_ascii_case("deflate")))
                .unwrap_or(false),
            leaf_only,
        }
    }
}

/// Build the initiator's opening block.
pub fn connect_block(listen_ip: Option<&str>, user_agent: &str, accept_deflate: bool) -> Block {
    let mut headers = BTreeMap::new();
    if let Some(ip) = listen_ip {
        headers.insert("listen-ip".to_string(), ip.to_string());
    }
    headers.insert("user-agent".to_string(), user_agent.to_string());
    headers.insert("accept".to_string(), CONTENT_TYPE.to_string());
    headers.insert("x-hub".to_string(), "False".to_string());
    if accept_deflate {
        headers.insert("accept-encoding".to_string(), "deflate".to_string());
    }
    Block {
        kind: StatusKind::Connect,
        headers,
    }
}

/// Build a hub's response block.
pub fn response_block(accepts: bool, user_agent: &str, needs_hub: bool, is_hub: bool) -> Block {
    let mut headers = BTreeMap::new();
    headers.insert("user-agent".to_string(), user_agent.to_string());
    headers.insert("content-type".to_string(), CONTENT_TYPE.to_string());
    if accepts {
        headers.insert("accept".to_string(), CONTENT_TYPE.to_string());
    }
    headers.insert("x-hub".to_string(), bool_word(is_hub).to_string());
    headers.insert("x-hub-needed".to_string(), bool_word(needs_hub).to_string());
    Block {
        kind: StatusKind::Response(200),
        headers,
    }
}

fn bool_word(b: bool) -> &'static str {
    if b {
        "True"
    } else {
        "False"
    }
}
