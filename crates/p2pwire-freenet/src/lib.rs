//! Freenet's FCPv2 client protocol.
//!
//! # The syntax
//!
//! A message is a name line, then zero or more `Key=Value` lines, then either `EndMessage`
//! (no payload) or a length field plus a `Data` line with the raw payload after it:
//!
//! ```text
//! ClientGet
//! Identifier=abc
//! URI=CHK@...
//! ReturnType=disk
//! EndMessage
//! ```
//!
//! # Why the parser is fussy
//!
//! * **Field keys are case-sensitive.** `identity` is not `Identity`. Lowercasing them accepts
//!   messages a real node would drop.
//! * **A value is split on the FIRST `=`, not the last.** URIs carry `=`.
//! * **A message ends at `EndMessage` or `Data`, never at a blank line.** Blank lines between
//!   messages are explicitly ignored, so a parser that stops at one desynchronises the stream.
//! * **A payload is read by LENGTH, not by line.** It may contain LF, CR, `Data` and
//!   `EndMessage`, so scanning for a line terminator corrupts every binary insert.
//! * **LF and CRLF are both legal but must not be mixed.** A mixture means two writers on one
//!   socket, so the stream is not what it appears to be.
//!
//! # Sources
//!
//! <https://github.com/hyphanet/wiki/wiki/FCPv2> for the syntax; hyphanet/fred's
//! `src/freenet/clients/fcp/FCPMessage.java` for the message names, which are what a node
//! actually dispatches on.

#![deny(missing_docs)]

use std::fmt;

/// The FCP protocol version a client announces.
pub const FCP_VERSION: &str = "2.0";

/// The largest payload this crate will accept, so a hostile `DataLength` cannot request a huge
/// allocation. Freenet's default block size is 32 KiB; a chunked transfer sends one block at a
/// time, so this is generous.
pub const MAX_PAYLOAD: usize = 1 << 20;

/// The client-to-node message names, from `FCPMessage.create()` in fred.
pub const KNOWN_CLIENT_MESSAGES: &[&str] = &[
    "ClientGet",
    "ClientHello",
    "ClientPut",
    "ClientPutComplexDir",
    "ClientPutDiskDir",
    "Disconnect",
    "GenerateSSK",
    "GetConfig",
    "GetNode",
    "GetPluginInfo",
    "GetRequestStatus",
    "ListPeer",
    "ListPeerNotes",
    "ListPeers",
    "ListPersistentRequests",
    "LoadPlugin",
    "ModifyConfig",
    "ModifyPeer",
    "ModifyPeerNote",
    "ModifyPersistentRequest",
    "ProbeRequest",
    "ReadFilename",
    "ReloadPlugin",
    "RemovePeer",
    "RemovePersistentRequest",
    "RemovePlugin",
    "RemoveRequest",
    "SendBookmark",
    "SendText",
    "SendURI",
    "Shutdown",
    "SubscribeUSK",
    "TestDDARequest",
    "TestDDAResponse",
    "UnsubscribeUSK",
    "WatchFeeds",
    "WatchGlobal",
    "WriteFilename",
];

/// The node-to-client message names, from the same dispatcher.
pub const KNOWN_NODE_MESSAGES: &[&str] = &[
    "AddPeer",
    "BookmarkFeed",
    "ConfigData",
    "Disconnect",
    "EndListPeers",
    "EndListPersistentRequests",
    "FCPPluginReply",
    "Feed",
    "FilterResult",
    "GeneratedMetadata",
    "GetConfig",
    "GetNode",
    "NodeHello",
    "Peer",
    "PeerNote",
    "PersistentGet",
    "PersistentPut",
    "PersistentPutDir",
    "PersistentRequestRemoved",
    "PluginInfo",
    "PluginRemoved",
    "PrivateDirFile",
    "ProtocolError",
    "PutFailed",
    "SentFeed",
    "SentPeer",
    "StartedCompression",
    "Status",
    "SubscribeUSK",
    "TestDDARequest",
    "TestDDAResponse",
    "URIFeed",
    "WatchGlobal",
];

// ---------------------------------------------------------------------------
// errors
// ---------------------------------------------------------------------------

/// Why an FCPv2 message could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FcpError {
    /// The buffer ended inside the field block.
    MissingTerminator,
    /// A line had no `=`.
    NotAField(String),
    /// A declared payload length was not a number.
    BadDataLength(String),
    /// A declared payload length exceeds [`MAX_PAYLOAD`].
    PayloadTooLarge(usize),
    /// The buffer held fewer payload bytes than the message declared.
    ShortPayload {
        /// What the message declared.
        declared: usize,
        /// What was present.
        available: usize,
    },
    /// LF and CRLF were mixed in one message.
    MixedLineEndings,
}

impl fmt::Display for FcpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FcpError::MissingTerminator => {
                write!(f, "the message has neither EndMessage nor Data")
            }
            FcpError::NotAField(s) => write!(f, "line {s:?} is not a Key=Value field"),
            FcpError::BadDataLength(s) => write!(f, "DataLength {s:?} is not a number"),
            FcpError::PayloadTooLarge(n) => {
                write!(f, "a {n}-byte payload exceeds the {MAX_PAYLOAD}-byte cap")
            }
            FcpError::ShortPayload { declared, available } => write!(
                f,
                "the message declares {declared} payload bytes but only {available} are present"
            ),
            FcpError::MixedLineEndings => write!(f, "LF and CRLF mixed in one message"),
        }
    }
}

impl std::error::Error for FcpError {}

// ---------------------------------------------------------------------------
// the message
// ---------------------------------------------------------------------------

/// One FCPv2 message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// The message name, e.g. `ClientGet`.
    pub name: String,
    /// The fields, in the order they were written. Order is preserved because a node may care
    /// and because re-encoding should reproduce the original bytes where possible.
    pub fields: Vec<(String, String)>,
    /// The binary payload, empty when there is none.
    pub payload: Vec<u8>,
    /// The name of the length field that carries the payload size, when there is a payload.
    ///
    /// `DataLength` for a plain put; `File.N.DataLength` for one chunk of a streamed transfer.
    /// Kept because the encoder must write exactly the field the receiving parser looks for.
    pub length_field: Option<String>,
}

impl Message {
    /// A message with no fields and no payload.
    pub fn new(name: &str) -> Self {
        Message {
            name: name.to_string(),
            fields: Vec::new(),
            payload: Vec::new(),
            length_field: None,
        }
    }

    /// Add a field.
    #[must_use]
    pub fn field(mut self, key: &str, value: &str) -> Self {
        self.fields.push((key.to_string(), value.to_string()));
        self
    }

    /// Attach a payload.
    ///
    /// The length field defaults to `DataLength`. A caller that has already added a
    /// `File.N.DataLength` field gets that one used instead, because writing both would give the
    /// node two conflicting lengths.
    #[must_use]
    pub fn with_payload(mut self, payload: Vec<u8>) -> Self {
        // Find an existing per-chunk length field, so the encoder does not add a second one.
        let existing = self
            .fields
            .iter()
            .find(|(k, _)| k == "DataLength" || k.ends_with(".DataLength"))
            .map(|(k, _)| k.clone());
        self.length_field = Some(existing.unwrap_or_else(|| "DataLength".to_string()));
        self.payload = payload;
        self
    }

    /// The value of a field, matched exactly.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// Encode to bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = String::new();
        out.push_str(&self.name);
        out.push('\n');
        for (k, v) in &self.fields {
            // A caller that set a length field by hand is overridden: the encoder is the only
            // thing that knows the payload length, and a disagreement desynchronises the peer.
            if k == "DataLength" || k.ends_with(".DataLength") {
                continue;
            }
            out.push_str(k);
            out.push('=');
            out.push_str(v);
            out.push('\n');
        }
        let mut bytes = out.into_bytes();
        if self.payload.is_empty() && self.length_field.is_none() {
            bytes.extend_from_slice(b"EndMessage\n");
        } else {
            let field = self.length_field.as_deref().unwrap_or("DataLength");
            bytes.extend_from_slice(format!("{field}={}\n", self.payload.len()).as_bytes());
            bytes.extend_from_slice(b"Data\n");
            bytes.extend_from_slice(&self.payload);
        }
        bytes
    }

    /// Decode one message, returning it and how many bytes it used.
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), FcpError> {
        // Blank lines between messages belong to no message; skip them.
        let mut start = 0usize;
        while start < buf.len() {
            let rest = &buf[start..];
            if rest.starts_with(b"\r\n") {
                start += 2;
            } else if rest.starts_with(b"\n") {
                start += 1;
            } else {
                break;
            }
        }

        let mut pos = start;
        let mut lines: Vec<&[u8]> = Vec::new();
        let mut crlf: Option<bool> = None;

        // Read lines until a terminator. Track whether this message uses LF or CRLF and refuse a
        // mixture, which the spec forbids.
        loop {
            if pos >= buf.len() {
                return Err(FcpError::MissingTerminator);
            }
            let nl = buf[pos..]
                .iter()
                .position(|&b| b == b'\n')
                .ok_or(FcpError::MissingTerminator)?;
            let raw = &buf[pos..pos + nl];
            let (line, this_crlf) = match raw.strip_suffix(b"\r") {
                Some(stripped) => (stripped, true),
                None => (raw, false),
            };
            match crlf {
                None => crlf = Some(this_crlf),
                Some(prev) if prev != this_crlf => return Err(FcpError::MixedLineEndings),
                _ => {}
            }
            pos += nl + 1;

            if line == b"EndMessage" {
                let (name, fields) = parse_head(&lines)?;
                return Ok((
                    Message {
                        name,
                        fields,
                        payload: Vec::new(),
                        length_field: None,
                    },
                    pos,
                ));
            }
            if line == b"Data" {
                let (name, fields) = parse_head(&lines)?;
                // The length field is the one named DataLength or ending in .DataLength.
                let (len_key, len_val) = lines
                    .iter()
                    .filter_map(|l| split_field(l))
                    .find(|(k, _)| *k == "DataLength" || k.ends_with(".DataLength"))
                    .ok_or_else(|| FcpError::BadDataLength("no length field before Data".into()))?;
                let declared: usize = len_val
                    .parse()
                    .map_err(|_| FcpError::BadDataLength(len_val.to_string()))?;
                if declared > MAX_PAYLOAD {
                    return Err(FcpError::PayloadTooLarge(declared));
                }
                let available = buf.len() - pos;
                if declared > available {
                    return Err(FcpError::ShortPayload {
                        declared,
                        available,
                    });
                }
                return Ok((
                    Message {
                        name,
                        fields,
                        payload: buf[pos..pos + declared].to_vec(),
                        length_field: Some(len_key.to_string()),
                    },
                    pos + declared,
                ));
            }
            lines.push(line);
        }
    }
}

/// A `Key=Value` line split on the FIRST `=`, so a value may contain more.
fn split_field(line: &[u8]) -> Option<(&str, &str)> {
    let s = std::str::from_utf8(line).ok()?;
    let (k, v) = s.split_once('=')?;
    Some((k, v))
}

/// Split the collected header lines into a name and fields.
fn parse_head(lines: &[&[u8]]) -> Result<(String, Vec<(String, String)>), FcpError> {
    let (first, rest) = lines.split_first().ok_or(FcpError::MissingTerminator)?;
    let name = String::from_utf8_lossy(first).to_string();
    let mut fields = Vec::with_capacity(rest.len());
    for l in rest {
        let (k, v) = split_field(l)
            .ok_or_else(|| FcpError::NotAField(String::from_utf8_lossy(l).into_owned()))?;
        fields.push((k.to_string(), v.to_string()));
    }
    Ok((name, fields))
}

// ---------------------------------------------------------------------------
// constructors for the messages a client sends
// ---------------------------------------------------------------------------

/// Where a fetched block should be delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReturnType {
    /// Discard the data; useful for probing.
    None,
    /// Write it to the directory the node was told about.
    Disk,
    /// Deliver it to the client on the FCP connection.
    Direct,
}

impl ReturnType {
    /// The wire spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            ReturnType::None => "none",
            ReturnType::Disk => "disk",
            ReturnType::Direct => "direct",
        }
    }

    /// The default priority class the spec's table gives.
    pub fn default_priority(self) -> &'static str {
        match self {
            ReturnType::None => "5",
            ReturnType::Disk => "4",
            ReturnType::Direct => "2",
        }
    }
}

/// The `ClientHello` that opens every connection.
pub fn client_hello(name: &str, version: &str) -> Message {
    Message::new("ClientHello")
        .field("Name", name)
        .field("ExpectedVersion", FCP_VERSION)
        .field("Version", version)
}

/// A `ClientGet`.
pub fn client_get(identifier: &str, uri: &str, return_type: ReturnType) -> Message {
    Message::new("ClientGet")
        .field("Identifier", identifier)
        .field("URI", uri)
        .field("ReturnType", return_type.as_str())
        .field("PriorityClass", return_type.default_priority())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_round_trips() {
        let m = Message::new("Ping").field("Identifier", "a=b");
        let (back, used) = Message::decode(&m.encode()).unwrap();
        assert_eq!(back, m);
        assert_eq!(used, m.encode().len());
    }

    #[test]
    fn a_payload_message_round_trips() {
        let m = Message::new("ClientPut")
            .field("Identifier", "x")
            .with_payload(vec![0u8, 10, 13, 255]);
        let (back, _) = Message::decode(&m.encode()).unwrap();
        assert_eq!(back.payload, m.payload);
    }
}
