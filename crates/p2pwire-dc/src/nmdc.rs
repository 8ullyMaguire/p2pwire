//! NMDC, the original Direct Connect protocol: a `$Command arg1 arg2|` text
//! protocol spoken to hubs and peers.
//!
//! The framing is the part that looks trivial and is not:
//!
//! * every command starts with `$`, every command ends with `|`, and **arguments are
//!   separated by a single space**. A literal space inside an argument is written
//!   `$` — so unescaping happens **after** splitting, never before, or a username
//!   containing a space gets split into two arguments;
//! * there is no length prefix and no escaping of `|`, so a `|` inside an argument
//!   is unrepresentable: an encoder that passes one through silently truncates the
//!   command;
//! * the `$Lock`/`$Key` handshake is a real algorithm (see [`lock2key`]), not a
//!   nonce echo, and a hub that gets it wrong disconnects before anything else works.
//!
//! This module is the codec and the lock. Hub state machines, the share scanner and
//! the search grammar are **not** here.

/// A literal space inside an NMDC argument.
pub const SPACE_ESCAPE: char = '$';
/// Terminates every NMDC command.
pub const COMMAND_END: char = '|';
/// Starts every NMDC command.
pub const COMMAND_START: char = '$';

/// One NMDC command: a name and its arguments, as they appeared on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    /// The command name without its leading `$`, e.g. `MyINFO` or `GetNickList`.
    pub name: String,
    /// The arguments, with `$`-escaped spaces already restored.
    pub args: Vec<String>,
}

impl Command {
    pub fn new(name: impl Into<String>, args: Vec<String>) -> Command {
        Command {
            name: name.into(),
            args,
        }
    }

    /// Encode to the bytes that go on the wire, `$Name arg1 arg2|`.
    ///
    /// Returns `None` if the command cannot be represented: a space becomes `$`, but
    /// there is no escape for `$`, `|`, or a newline, so those are refused rather than
    /// emitted as a command the receiving hub will parse differently.
    pub fn encode(&self) -> Option<String> {
        let mut out = String::with_capacity(16 + self.name.len());
        out.push(COMMAND_START);
        // The command name itself cannot contain a space, `|`, or `$`.
        if self.name.is_empty()
            || self.name.contains([' ', COMMAND_END, COMMAND_START, '\n', '\r'])
        {
            return None;
        }
        out.push_str(&self.name);
        for arg in &self.args {
            out.push(' ');
            for ch in arg.chars() {
                match ch {
                    ' ' => out.push(SPACE_ESCAPE),
                    // A `|` would end the command early and a `$` would become an
                    // escaped space on the far side: both change the parse.
                    COMMAND_END | COMMAND_START | '\n' | '\r' => return None,
                    other => out.push(other),
                }
            }
        }
        out.push(COMMAND_END);
        Some(out)
    }

    /// Parse one command from the front of `buf`, returning it and how many bytes
    /// were consumed.
    ///
    /// `Ok(None)` means the command is not yet complete — NMDC is a stream protocol
    /// over TCP, so a frame can be split anywhere.
    pub fn parse(buf: &[u8]) -> Result<Option<(Command, usize)>, NmdcError> {
        if buf.is_empty() {
            return Ok(None);
        }
        if buf[0] != b'$' {
            return Err(NmdcError::NotACommand(buf[0]));
        }
        let Some(end) = buf.iter().position(|b| *b == b'|') else {
            return Ok(None);
        };
        let body = &buf[1..end];
        // Arguments are split on single spaces BEFORE unescaping, because `$` stands
        // for a literal space and must not act as a separator.
        let text = std::str::from_utf8(body).map_err(|_| NmdcError::NotUtf8)?;
        let mut parts = text.split(' ');
        let name = parts.next().unwrap_or("").to_string();
        if name.is_empty() {
            return Err(NmdcError::EmptyCommand);
        }
        let args: Vec<String> = parts
            .map(|a| a.replace(SPACE_ESCAPE, " "))
            .collect();
        Ok(Some((Command { name, args }, end + 1)))
    }

    /// Parse every complete command in `buf`, and report how many bytes were used.
    pub fn parse_all(buf: &[u8]) -> Result<(Vec<Command>, usize), NmdcError> {
        let mut out = Vec::new();
        let mut at = 0;
        while let Some((c, used)) = Command::parse(&buf[at..])? {
            out.push(c);
            at += used;
        }
        Ok((out, at))
    }

    /// The argument at `index`, if present.
    pub fn arg(&self, index: usize) -> Option<&str> {
        self.args.get(index).map(|s| s.as_str())
    }
}

/// Why an NMDC command could not be parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NmdcError {
    /// The buffer does not start with `$`.
    NotACommand(u8),
    /// The command name was empty, i.e. the wire carried `$|`.
    EmptyCommand,
    /// The command was not valid UTF-8.
    ///
    /// NMDC predates a charset agreement; DC++ and ncdc negotiate `UTF-8` via
    /// `$Supports`, and this codec only accepts UTF-8 because guessing a fallback
    /// encoding silently corrupts nicknames.
    NotUtf8,
}

impl std::fmt::Display for NmdcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NmdcError::NotACommand(b) => write!(f, "expected `$`, got {b:#04x}"),
            NmdcError::EmptyCommand => write!(f, "empty command name"),
            NmdcError::NotUtf8 => write!(f, "command is not UTF-8"),
        }
    }
}

impl std::error::Error for NmdcError {}

/// Escape a byte for the `$Key` reply.
///
/// The six bytes that would either confuse the hub's line parser or be
/// unrepresentable are written as `/%%DCNnnn%%/`. A key containing one of them
/// unescaped is the classic "wrong password" on hubs that accept any password.
fn escape_key_byte(out: &mut Vec<u8>, b: u8) {
    match b {
        0 | 5 | 36 | 96 | 124 | 126 => {
            out.extend_from_slice(format!("/%DCN{b:03}%/").as_bytes());
        }
        other => out.push(other),
    }
}

/// Compute the `$Key` reply to a hub's `$Lock` challenge.
///
/// The algorithm, as implemented by both `ncdc` and `dcfury`:
///
/// ```text
/// key[0] = lock[0] ^ lock[len-1] ^ lock[len-2] ^ 5
/// key[n] = lock[n] ^ lock[n-1]        for n in 1..len
/// key[n] = (key[n] << 4) | (key[n] >> 4)   (nibble swap, masked to a byte)
/// ```
///
/// then the six unprintable/hostile bytes are escaped. `key[n]` must be computed
/// from the **original** lock bytes; an in-place loop that runs forwards corrupts
/// `lock[n-1]` before it is read and produces a key that looks plausible and is wrong.
///
/// Returns `None` for a lock shorter than 3 bytes, which has no valid answer.
///
/// The key is **bytes, not text**: most bytes of a real key are above 0x80, and
/// carrying them in a `String` would UTF-8 encode each into two bytes and produce a
/// key the hub rejects. Only the six escaped forms are ASCII.
pub fn lock2key(lock: &[u8]) -> Option<Vec<u8>> {
    let len = lock.len();
    if len < 3 {
        return None;
    }
    let mut key = vec![0u8; len];
    key[0] = lock[0] ^ lock[len - 1] ^ lock[len - 2] ^ 5;
    for n in 1..len {
        key[n] = lock[n] ^ lock[n - 1];
    }
    let mut out = Vec::with_capacity(len + 32);
    for b in key {
        let swapped = b.rotate_left(4);
        escape_key_byte(&mut out, swapped);
    }
    Some(out)
}
