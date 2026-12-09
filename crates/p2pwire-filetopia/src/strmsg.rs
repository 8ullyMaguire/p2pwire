//! The string channel that shares a connection with the packet stream.
//!
//! `ConnectionManager.isStringData(byte[])`, read off the bytecode:
//!
//! ```text
//! byte[] b = new byte[3];
//! System.arraycopy(data, 0, b, 0, 3);          // throws if data.length < 3
//! return new String(b, UTF-8).equals("STR");
//! ```
//!
//! A chunk that starts with `STR` is a string message and is handed to the listener as text; any
//! other chunk goes to the framed reader. The discriminator is therefore a three-byte prefix on
//! the same stream, which means a framed packet whose first three bytes were `53 54 52` would be
//! swallowed as a message. Filetopia's own packet header starts with the protocol revision `04`,
//! so the two do not collide in practice — [`parse`] documents the check rather than relying on
//! that luck.

/// The three bytes that mark a chunk as a string message.
pub const TAG: &[u8; 3] = b"STR";

/// Why a chunk could not be classified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrMsgError {
    /// Fewer than three bytes, where the client's `arraycopy` throws.
    TooShort { len: usize },
    /// The bytes after the tag are not UTF-8.
    NotUtf8,
}

impl core::fmt::Display for StrMsgError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            StrMsgError::TooShort { len } => {
                write!(f, "a string message is at least 3 bytes, got {len}")
            }
            StrMsgError::NotUtf8 => write!(f, "a string message is UTF-8"),
        }
    }
}

impl std::error::Error for StrMsgError {}

/// Whether a chunk is a string message: its first three bytes are `STR`.
pub fn is_string_data(data: &[u8]) -> Result<bool, StrMsgError> {
    if data.len() < TAG.len() {
        return Err(StrMsgError::TooShort { len: data.len() });
    }
    Ok(&data[..TAG.len()] == TAG)
}

/// The wire form of a string message: the tag followed by the text.
pub fn build(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(TAG.len() + text.len());
    out.extend_from_slice(TAG);
    out.extend_from_slice(text.as_bytes());
    out
}

/// The text of a string message, or `None` when the chunk is not one.
pub fn parse(data: &[u8]) -> Result<Option<&str>, StrMsgError> {
    if !is_string_data(data)? {
        return Ok(None);
    }
    core::str::from_utf8(&data[TAG.len()..])
        .map(Some)
        .map_err(|_| StrMsgError::NotUtf8)
}
