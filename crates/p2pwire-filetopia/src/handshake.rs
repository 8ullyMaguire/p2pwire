//! The connect-time greeting: a bare nickname, and the rule that recognises it.
//!
//! From `P2PConnection.connectionOpened`: `socket.write((getNick() + ConnSufix).getBytes(UTF-8))`
//! — written straight to the socket, before any `Header` and outside any `Cipher`. `ConnSufix` is
//! assigned the empty string in the constructor, so the greeting is the nickname alone.
//!
//! From `P2PListener$Peer.packetReceived`: if `peerID == null`, the chunk is
//! `new String(data, UTF-8).trim()` and that becomes the peer id; the method returns without
//! consulting the packet layer at all. Every later chunk is framed.
//!
//! So the first thing on a Filetopia connection is a string that is not a packet, and the only
//! thing separating it from one is state — which is why [`parse_greeting`] refuses inputs that
//! would name no peer rather than returning an empty name.

/// Why a greeting could not be produced or read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeError {
    /// The nickname is empty or whitespace only, so `trim()` would leave no peer identity.
    Empty,
    /// The bytes are not valid UTF-8, so the client's `new String(data, UTF-8)` would have
    /// substituted replacement characters and named a peer that was never there.
    NotUtf8,
}

impl core::fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            HandshakeError::Empty => write!(f, "a greeting must name a peer"),
            HandshakeError::NotUtf8 => write!(f, "a greeting is UTF-8"),
        }
    }
}

impl std::error::Error for HandshakeError {}

/// The bytes the connecting end sends first: the nickname, UTF-8, with nothing added.
pub fn greeting(nick: &str) -> Result<Vec<u8>, HandshakeError> {
    if nick.trim().is_empty() {
        return Err(HandshakeError::Empty);
    }
    Ok(nick.as_bytes().to_vec())
}

/// Read the peer's greeting the way `packetReceived` does: UTF-8, then trim.
pub fn parse_greeting(data: &[u8]) -> Result<String, HandshakeError> {
    let text = core::str::from_utf8(data).map_err(|_| HandshakeError::NotUtf8)?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(HandshakeError::Empty);
    }
    Ok(trimmed.to_string())
}
