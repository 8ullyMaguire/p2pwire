//! Ares Galaxy's supernode/user TCP framing.
//!
//! Ares splits its nodes into ultrapeers (*supernodes*) that carry the search traffic and leaves
//! (*clients*) that hold the files. Both speak one framing to each other: a length, a command byte,
//! and a payload.
//!
//! # The frame
//!
//! ```text
//!  0      2      3            3+len
//!  +------+------+---------------+
//!  | len  | cmd  |    payload    |
//!  +------+------+---------------+
//!   u16 LE   u8
//! ```
//!
//! `receiveSupernode` accumulates exactly three header bytes and then reads the length from
//! bytes 0..2 and the command from byte 2. The length counts the **payload only** - see
//! [`FrameMode`] for the exception.
//!
//! # Why the mode is a parameter
//!
//! `send_back` in `thread_supernode.pas` has two paths that disagree about what the length word
//! covers:
//!
//! * `GlobUser.encrypted_out` set - `int_2_word_string(length(out_buffer_global)) + chr(cmd) +
//!   out_buffer_global`: payload only, no check bytes.
//! * encryption on but not `encrypted_out` - `lencon := lento+2`, then `chr(cmd)`, then
//!   `str[4] := byte1_ransendchr[1]`, `str[5] := byte1_ransendchr2[1]`, then the ciphertext: the
//!   length covers the two check bytes as well.
//!
//! The length word alone cannot distinguish them (a 13-byte encrypted payload and a 15-byte
//! plaintext one both declare 13), so the mode has to come from the handshake and is passed in
//! rather than guessed.
//!
//! # Not implemented
//!
//! The cipher (`a1`, the `52845`/`22719` chained xor), the supernode handshake that derives the
//! per-connection seeds `my_sc`/`my_ca`, the compressed-stream variant
//! (`parse_supernode_decompressed_stream`), UDP file transfer, and every command's payload layout.
//!
//! Sources: `thread_supernode.pas`, `helper_strings.pas`, `const_commands.pas` in
//! <https://github.com/CWBudde/AresGalaxy>, a maintained fork of Ares Galaxy.

#![deny(missing_docs)]

use std::fmt;

/// The three header bytes: a `uint16` length then a command byte.
pub const ARES_HEADER_LEN: usize = 3;

/// The two check bytes [`FrameMode::Encrypted`] inserts between the command and the payload.
pub const ARES_CHECK_LEN: usize = 2;

/// The largest payload a `uint16` length can describe.
pub const MAX_PAYLOAD: usize = u16::MAX as usize;

/// Which of `send_back`'s two length conventions a frame uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameMode {
    /// The length counts the payload only: `<len u16 LE><cmd><payload>`.
    Plaintext,
    /// The length counts the payload **plus the two check bytes**: `<len u16 LE><cmd><c1><c2><payload>`.
    Encrypted,
}

// ---------------------------------------------------------------------------
// errors
// ---------------------------------------------------------------------------

/// Why a frame could not be written or read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AresError {
    /// The payload is larger than a `uint16` length can describe.
    PayloadTooLarge,
    /// The buffer is shorter than the header, or shorter than the declared length.
    Truncated,
}

impl fmt::Display for AresError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AresError::PayloadTooLarge => {
                write!(f, "a payload must be at most {MAX_PAYLOAD} bytes")
            }
            AresError::Truncated => f.write_str("the buffer is shorter than the frame"),
        }
    }
}

impl std::error::Error for AresError {}

// ---------------------------------------------------------------------------
// the length word
// ---------------------------------------------------------------------------

/// Read the length word: a `uint16`, **little-endian**.
///
/// `int_2_word_string` is a bare `move(numero, Result[1], 2)` of a `Word`, so the bytes go out in
/// host order - little-endian on every platform Ares was ever built for.
pub fn read_length(buf: &[u8]) -> Result<u16, AresError> {
    if buf.len() < 2 {
        return Err(AresError::Truncated);
    }
    Ok(u16::from_le_bytes([buf[0], buf[1]]))
}

/// Write the length word, little-endian.
pub fn write_length(v: u16) -> [u8; 2] {
    v.to_le_bytes()
}

// ---------------------------------------------------------------------------
// frames
// ---------------------------------------------------------------------------

/// A parsed frame, borrowing its payload from the input buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame<'a> {
    /// The command byte.
    pub command: u8,
    /// The payload, with the check bytes (if any) removed.
    pub payload: &'a [u8],
    /// The two check bytes, present only in [`FrameMode::Encrypted`].
    pub check_bytes: Option<[u8; ARES_CHECK_LEN]>,
    /// How many bytes of the input this frame used.
    pub consumed: usize,
}

/// Build a plaintext frame: length, command, payload.
pub fn serialise_frame(command: u8, payload: &[u8]) -> Result<Vec<u8>, AresError> {
    if payload.len() > MAX_PAYLOAD {
        return Err(AresError::PayloadTooLarge);
    }
    let mut out = Vec::with_capacity(ARES_HEADER_LEN + payload.len());
    out.extend_from_slice(&write_length(payload.len() as u16));
    out.push(command);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Build an encrypted frame: length, command, two check bytes, payload.
///
/// The length is `payload.len() + 2`, matching `lencon := lento+2` in `send_back`. The payload
/// itself is written as given - encrypting it is the caller's job, since the cipher's state comes
/// from the handshake.
pub fn serialise_encrypted_frame(
    command: u8,
    payload: &[u8],
    check_bytes: [u8; ARES_CHECK_LEN],
) -> Result<Vec<u8>, AresError> {
    let declared = payload.len() + ARES_CHECK_LEN;
    if declared > MAX_PAYLOAD {
        return Err(AresError::PayloadTooLarge);
    }
    let mut out = Vec::with_capacity(ARES_HEADER_LEN + declared);
    out.extend_from_slice(&write_length(declared as u16));
    out.push(command);
    out.extend_from_slice(&check_bytes);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Parse the first frame in `buf` according to `mode`.
pub fn parse_frame(buf: &[u8], mode: FrameMode) -> Result<Frame<'_>, AresError> {
    let len = read_length(buf)? as usize;
    let body_start = ARES_HEADER_LEN;
    let total = body_start + len;
    if buf.len() < total {
        return Err(AresError::Truncated);
    }
    let command = buf[2];
    let body = &buf[body_start..total];
    match mode {
        FrameMode::Plaintext => Ok(Frame {
            command,
            payload: body,
            check_bytes: None,
            consumed: total,
        }),
        FrameMode::Encrypted => {
            if body.len() < ARES_CHECK_LEN {
                return Err(AresError::Truncated);
            }
            Ok(Frame {
                command,
                payload: &body[ARES_CHECK_LEN..],
                check_bytes: Some([body[0], body[1]]),
                consumed: total,
            })
        }
    }
}

// ---------------------------------------------------------------------------
// the command vocabulary
// ---------------------------------------------------------------------------

/// Command bytes, read from `const_commands.pas`.
///
/// Only the ones this crate's framing tests pin are here; the full table is 150+ entries and
/// belongs to a payload crate that can also document each one's arguments.
pub mod commands {
    /// `MSG_CLIENT_LOGIN_REQ` - a client or supernode login.
    pub const MSG_CLIENT_LOGIN_REQ: u8 = 0;
    /// `MSG_CLIENT_CHAT_NEWPUSHNOCRYPT` - open a direct chat without the cipher.
    pub const MSG_CLIENT_CHAT_NEWPUSHNOCRYPT: u8 = 6;
    /// `MSG_CLIENT_ADD_SEARCH_NEW` - a search request.
    pub const MSG_CLIENT_ADD_SEARCH_NEW: u8 = 9;
    /// `MSG_CLIENT_ENDOFSEARCH` - the search's result set is complete.
    pub const MSG_CLIENT_ENDOFSEARCH: u8 = 12;
    /// `MSG_CLIENT_ADD_SEARCH_NEWUNICODE` - a search request with UTF-16 terms.
    pub const MSG_CLIENT_ADD_SEARCH_NEWUNICODE: u8 = 13;
    /// `MSG_CLIENT_BROWSE_REQ` - request a peer's file list.
    pub const MSG_CLIENT_BROWSE_REQ: u8 = 71;
    /// `MSG_CLIENT_CHAT_NEWPUSH` - open a direct chat.
    pub const MSG_CLIENT_CHAT_NEWPUSH: u8 = 73;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_round_trips() {
        let f = serialise_frame(9, b"search").unwrap();
        let p = parse_frame(&f, FrameMode::Plaintext).unwrap();
        assert_eq!(p.command, 9);
        assert_eq!(p.payload, b"search");
        assert_eq!(p.consumed, f.len());
    }
}
