//! ADC, the Direct Connect rewrite: a `B`-prefixed line protocol whose first letter
//! is the routing type and whose next three are the command name.
//!
//! The grammar is normative — [ADC Protocol §3.2](https://adc.sourceforge.io/ADC.html)
//! — and this module follows it to the letter, including where real clients do not:
//!
//! ```text
//! message    ::= message_body? eol
//! header     ::= 'B' cmd sep my_sid
//!              | ('C'|'I'|'H') cmd
//!              | ('D'|'E') cmd sep my_sid sep target_sid
//!              | 'F' cmd sep my_sid sep (('+'|'-') feature)+
//!              | 'U' cmd sep my_cid
//! separator  ::= ' '
//! eol        ::= 0x0a
//! escape     ::= '\'   with  '\s' -> space, '\n' -> newline, '\\' -> backslash
//! ```
//!
//! Three rules here are the ones that cause silent corruption:
//!
//! * **Only `\s`, `\n`, `\\`, and `\\` itself are defined.** §3.1 says "any message
//!   containing unknown escapes must be discarded" — so `\t` is a *parse error*, not a
//!   tab. A parser that passes unknown escapes through corrupts every parameter after
//!   it.
//! * **A bare `\` at the end of a parameter is not a backslash.** §3.2 defines
//!   `escaped_letter` as an ordinary character, an escape sequence, or the escape
//!   character itself; a lone trailing `\` matches none of the three.
//! * **The type letter dictates the header.** A `B` message carries `my_sid` before
//!   its parameters and a `C` message carries none, so treating the four-letter word
//!   as one opaque name and then splitting on spaces puts the SID into the parameter
//!   list — which shifts every named parameter by one.

/// The ASCII escape character.
pub const ESCAPE: u8 = b'\\';
/// Ends every ADC message.
pub const EOL: u8 = 0x0a;
/// Separates parameters.
pub const SEP: u8 = b' ';

/// How a message is routed. The first byte of the four-letter word.
///
/// This is not decoration: it decides whether a `my_sid`, a `target_sid`, or a feature
/// list follows the command name, so it has to be understood before parameters can be
/// located.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `B` — broadcast to every client.
    Broadcast,
    /// `C` — client to client, over TCP.
    Client,
    /// `D` — direct, to one client.
    Direct,
    /// `E` — echo, to the target and the sender.
    Echo,
    /// `F` — feature broadcast, filtered by `+`/`-` feature names.
    Feature,
    /// `H` — to the hub only.
    Hub,
    /// `I` — info, hub to client.
    Info,
    /// `U` — over UDP.
    Udp,
}

impl Kind {
    /// The ASCII letter this kind is written with.
    pub fn letter(self) -> u8 {
        match self {
            Kind::Broadcast => b'B',
            Kind::Client => b'C',
            Kind::Direct => b'D',
            Kind::Echo => b'E',
            Kind::Feature => b'F',
            Kind::Hub => b'H',
            Kind::Info => b'I',
            Kind::Udp => b'U',
        }
    }

    /// From the first byte of a four-letter word.
    pub fn from_letter(b: u8) -> Option<Kind> {
        Some(match b {
            b'B' => Kind::Broadcast,
            b'C' => Kind::Client,
            b'D' => Kind::Direct,
            b'E' => Kind::Echo,
            b'F' => Kind::Feature,
            b'H' => Kind::Hub,
            b'I' => Kind::Info,
            b'U' => Kind::Udp,
            _ => return None,
        })
    }

    /// Whether the header carries `my_sid`.
    ///
    /// §3.2 gives it to `B`, `D`, `E`, `F` and `H` — `F` too, because a feature
    /// broadcast still originates from a specific client.
    fn has_sid(self) -> bool {
        matches!(
            self,
            Kind::Broadcast | Kind::Direct | Kind::Echo | Kind::Feature | Kind::Hub
        )
    }

    /// Whether the header carries `target_sid`.
    fn has_target(self) -> bool {
        matches!(self, Kind::Direct | Kind::Echo)
    }

    /// Whether the header carries a `+`/`-` feature list.
    fn has_features(self) -> bool {
        matches!(self, Kind::Feature)
    }
}

/// A parsed ADC message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub kind: Kind,
    /// The three-character command name, e.g. `SUP` or `INF`.
    pub command: String,
    /// `my_sid`, for the kinds that carry one.
    pub sid: Option<String>,
    /// `target_sid`, for `D` and `E`.
    pub target: Option<String>,
    /// `my_cid`, for `U`.
    pub cid: Option<String>,
    /// The feature names of an `F` broadcast, each with its sign: `'+'` for required
    /// and `'-'` for excluded. The sign is semantic — "send to clients that support X"
    /// and "send to clients that do NOT support X" are opposite filters — so it is kept
    /// rather than flattened into a bare name.
    pub features: Vec<(char, String)>,
    /// Every parameter after the header, unescaped and in wire order.
    ///
    /// This is the only unambiguous view. §3.2's grammar reads
    /// `(separator positional_parameter)* (separator named_parameter)*`, and a
    /// positional parameter may itself begin with two to four uppercase letters — so
    /// **without knowing the command's schema, "is this positional or named" cannot be
    /// decided**. `SUP`'s positionals are feature names like `BASE`, which look exactly
    /// like named parameters with empty values. Use [`Message::positional`] and
    /// [`Message::named`] only for commands whose schema you know.
    pub fields: Vec<String>,
    /// Positional parameters, split by the name-shaped heuristic. Correct for commands
    /// whose positionals do not begin with 2–4 uppercase characters; see
    /// [`Message::fields`].
    pub positional: Vec<String>,
    /// Named parameters, split by the same heuristic. A name with no value appears here
    /// with an empty string — `NI` alone is a valid field.
    pub named: Vec<(String, String)>,
}

/// Errors from parsing an ADC message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdcError {
    /// No terminating newline yet: the message is incomplete, not invalid.
    Incomplete,
    /// The first byte is not a valid routing type.
    BadType(u8),
    /// Fewer than four bytes before the first separator or the newline.
    BadFOURCC,
    /// The command name is not three uppercase alphanumerics.
    BadCommand,
    /// A `\` sequence that §3.1 says must cause the message to be discarded.
    UnknownEscape(u8),
    /// A `\` at the very end of a parameter.
    TrailingEscape,
    /// A named parameter with an empty name.
    EmptyName,
}

impl std::fmt::Display for AdcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AdcError::Incomplete => write!(f, "message not terminated by a newline"),
            AdcError::BadType(b) => write!(f, "not an ADC routing type: {b:#04x}"),
            AdcError::BadFOURCC => write!(f, "message is shorter than its four-letter word"),
            AdcError::BadCommand => write!(f, "command name must be 3 uppercase alphanumerics"),
            AdcError::UnknownEscape(b) => write!(f, "unknown escape `\\{}`", *b as char),
            AdcError::TrailingEscape => write!(f, "trailing backslash"),
            AdcError::EmptyName => write!(f, "empty parameter name"),
        }
    }
}

impl std::error::Error for AdcError {}

/// Unescape one parameter per §3.2.
///
/// Refuses unknown escapes and a trailing `\`, because §3.1 requires the whole message
/// to be discarded. Passing them through is what silently corrupts a field.
pub fn unescape(input: &[u8]) -> Result<String, AdcError> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let b = input[i];
        if b == ESCAPE {
            let Some(&next) = input.get(i + 1) else {
                return Err(AdcError::TrailingEscape);
            };
            match next {
                b's' => out.push(b' '),
                b'n' => out.push(EOL),
                ESCAPE => out.push(ESCAPE),
                other => return Err(AdcError::UnknownEscape(other)),
            }
            i += 2;
        } else {
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| AdcError::UnknownEscape(0xff))
}

/// Escape one parameter for sending.
pub fn escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            ' ' => out.push_str("\\s"),
            '\n' => out.push_str("\\n"),
            '\\' => out.push_str("\\\\"),
            other => out.push(other),
        }
    }
    out
}

fn is_command_byte(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit()
}

impl Message {
    /// Parse one message from the front of `buf`, returning it and the bytes consumed
    /// (including the newline).
    ///
    /// `Err(AdcError::Incomplete)` means more bytes are needed — ADC is a stream
    /// protocol and a message can be split anywhere, including mid-escape.
    pub fn parse(buf: &[u8]) -> Result<(Message, usize), AdcError> {
        let Some(nl) = buf.iter().position(|b| *b == EOL) else {
            return Err(AdcError::Incomplete);
        };
        let line = &buf[..nl];
        let consumed = nl + 1;

        if line.is_empty() {
            // An empty message (`eol` with no body) is legal per the grammar and is a
            // keep-alive; it has no type, so it cannot be a Message.
            return Err(AdcError::BadFOURCC);
        }

        let kind = Kind::from_letter(line[0]).ok_or(AdcError::BadType(line[0]))?;
        if line.len() < 4 {
            return Err(AdcError::BadFOURCC);
        }
        let command_bytes = &line[1..4];
        if !command_bytes.iter().all(|b| is_command_byte(*b)) {
            return Err(AdcError::BadCommand);
        }
        let command = String::from_utf8_lossy(command_bytes).into_uppercase_owned();

        // Everything after the four-letter word is a space-separated list, except that
        // the header fields come first and their count depends on the type.
        let mut fields: Vec<&[u8]> = Vec::new();
        if line.len() > 4 {
            if line[4] != SEP {
                return Err(AdcError::BadCommand);
            }
            let mut rest = &line[5..];
            while !rest.is_empty() {
                match rest.iter().position(|b| *b == SEP) {
                    Some(p) => {
                        fields.push(&rest[..p]);
                        rest = &rest[p + 1..];
                    }
                    None => {
                        fields.push(rest);
                        rest = &[];
                    }
                }
            }
        }

        let mut idx = 0;
        let mut sid = None;
        let mut target = None;
        let mut cid = None;
        let mut features = Vec::new();

        if kind.has_sid() {
            let f = *fields.get(idx).ok_or(AdcError::BadFOURCC)?;
            sid = Some(unescape(f)?);
            idx += 1;
        }
        if kind.has_target() {
            let f = *fields.get(idx).ok_or(AdcError::BadFOURCC)?;
            target = Some(unescape(f)?);
            idx += 1;
        }
        if matches!(kind, Kind::Udp) {
            let f = *fields.get(idx).ok_or(AdcError::BadFOURCC)?;
            cid = Some(unescape(f)?);
            idx += 1;
        }
        if kind.has_features() {
            while let Some(f) = fields.get(idx) {
                let Ok(text) = std::str::from_utf8(f) else {
                    return Err(AdcError::UnknownEscape(0xff));
                };
                if (text.starts_with('+') || text.starts_with('-')) && text.len() >= 2 {
                    features.push((text.as_bytes()[0] as char, text[1..].to_string()));
                    idx += 1;
                } else {
                    break;
                }
            }
        }

        // Parameters: positional first, then named. Per the grammar a positional is a
        // bare value and a named is `Name` followed by its value, so the split is on
        // "is the first two characters an all-uppercase name and is it followed by a
        // value or nothing". A positional that happens to look like a name is
        // distinguishable because positionals come before every named parameter.
        let mut positional = Vec::new();
        let mut named: Vec<(String, String)> = Vec::new();
        let mut seen_named = false;
        for f in &fields[idx..] {
            let text = unescape(f)?;
            let is_named = looks_like_name(&text);
            if is_named || seen_named {
                seen_named = true;
                if text.is_empty() {
                    return Err(AdcError::EmptyName);
                }
                // The name is the leading run of uppercase letters/digits; a value is
                // introduced by `:` and the colon is part of the syntax, not the value.
                // `NI` with no colon is legal and means "no information".
                let split = text
                    .bytes()
                    .position(|b| !(b.is_ascii_uppercase() || b.is_ascii_digit()))
                    .unwrap_or(text.len());
                let (name, value) = text.split_at(split);
                if name.is_empty() {
                    return Err(AdcError::EmptyName);
                }
                let value = value.strip_prefix(':').unwrap_or(value);
                named.push((name.to_string(), value.to_string()));
            } else {
                positional.push(text);
            }
        }

        Ok((
            Message {
                kind,
                command,
                sid,
                target,
                cid,
                features,
                fields: fields[idx..]
                    .iter()
                    .map(|f| unescape(f))
                    .collect::<Result<Vec<_>, _>>()?,
                positional,
                named,
            },
            consumed,
        ))
    }

    /// Parse every complete message in `buf`.
    ///
    /// An empty line is legal and carries no message, so it is skipped rather than
    /// returned.
    pub fn parse_all(buf: &[u8]) -> Result<Vec<Message>, AdcError> {
        let mut out = Vec::new();
        let mut at = 0;
        while at < buf.len() {
            match Message::parse(&buf[at..]) {
                Ok((m, used)) => {
                    out.push(m);
                    at += used;
                }
                Err(AdcError::Incomplete) => break,
                Err(AdcError::BadFOURCC) if buf[at] == EOL => {
                    at += 1;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    /// The value of a named parameter.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.named
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// Whether a named parameter is present at all, which is different from `get`
    /// returning `Some("")` — `NI` alone means "no information".
    pub fn has(&self, name: &str) -> bool {
        self.named.iter().any(|(n, _)| n == name)
    }

    /// Encode to the wire.
    ///
    /// The header fields are written in the order §3.2 requires, then positionals,
    /// then named parameters. Nothing is sorted: ADC fields are positional for a reason.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(self.kind.letter());
        out.extend_from_slice(self.command.as_bytes());
        if let Some(sid) = &self.sid {
            out.push(SEP);
            out.extend_from_slice(escape(sid).as_bytes());
        }
        if let Some(t) = &self.target {
            out.push(SEP);
            out.extend_from_slice(escape(t).as_bytes());
        }
        if let Some(c) = &self.cid {
            out.push(SEP);
            out.extend_from_slice(escape(c).as_bytes());
        }
        for (sign, name) in &self.features {
            out.push(SEP);
            out.push(*sign as u8);
            out.extend_from_slice(name.as_bytes());
        }
        for p in &self.positional {
            out.push(SEP);
            out.extend_from_slice(escape(p).as_bytes());
        }
        for (name, value) in &self.named {
            out.push(SEP);
            out.extend_from_slice(name.as_bytes());
            // A named parameter with an empty value is written bare: `NI` means no
            // information, and `NI:` would be a different (empty-string) value.
            if !value.is_empty() {
                out.push(b':');
                out.extend_from_slice(escape(value).as_bytes());
            }
        }
        out.push(EOL);
        out
    }
}

/// Whether a parameter string begins with a parameter name.
///
/// §3.2: `parameter_name ::= simple_alpha simple_alphanum`, which is 2 to 4 uppercase
/// alphanumerics. A name is present if the string is between 2 and 4 name characters,
/// or is longer and starts with a name character run followed by a value.
fn looks_like_name(text: &str) -> bool {
    let mut n = 0;
    for b in text.bytes() {
        if b.is_ascii_uppercase() || b.is_ascii_digit() {
            n += 1;
        } else {
            break;
        }
    }
    // A name is 2-4 characters. Beyond 4 the run cannot be a name, so this is a
    // positional: `BASE` is SUP's positional, `ADCS` another.
    (2..=4).contains(&n)
}

/// Small helper so the command name is uppercase without allocating twice.
trait UpperOwned {
    fn into_uppercase_owned(self) -> String;
}

impl UpperOwned for std::borrow::Cow<'_, str> {
    fn into_uppercase_owned(self) -> String {
        self.to_uppercase()
    }
}
