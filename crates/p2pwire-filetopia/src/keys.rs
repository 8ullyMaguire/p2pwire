//! The two RC4 keys of a connection, derived from the two IP address strings.
//!
//! From `P2PListener$Peer.<init>`, read off the bytecode:
//!
//! ```text
//! local6 = ownIP  + "..ft..";  local6 = local6.substring(0, 8);   // SecretKeySpec, ENCRYPT_MODE
//! local7 = peerIP + "..ft..";  local7 = local7.substring(0, 8);   // SecretKeySpec, DECRYPT_MODE
//! ```
//!
//! The suffix never survives the cut, so it has no effect on the key: the key is the first eight
//! **characters** of an address string, encoded UTF-8. For two peers in `192.168.0.0/16` that is
//! the same eight bytes in both directions.
//!
//! `String.substring(0, 8)` throws for a shorter string, so an address that cannot supply eight
//! characters cannot key a connection — [`stream_keys`] refuses it rather than hashing something
//! the client would never have used.

/// Why two addresses could not key a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    /// An address string was shorter than the eight characters the client cuts.
    TooShort { len: usize },
}

impl core::fmt::Display for KeyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            KeyError::TooShort { len } => {
                write!(f, "an address must be at least 8 characters to key a connection, got {len}")
            }
        }
    }
}

impl std::error::Error for KeyError {}

/// The eight characters the client keeps, or an error if there are fewer.
fn cut(address: &str) -> Result<&[u8], KeyError> {
    // The client works on `char`s, so an eight-character cut of a multi-byte string is eight
    // chars and not eight bytes; UTF-8 addresses are ASCII in practice, so this matches unless
    // one is not.
    let mut count = 0usize;
    for (i, c) in address.char_indices() {
        count += 1;
        if count == 8 {
            return Ok(&address.as_bytes()[..i + c.len_utf8()]);
        }
    }
    Err(KeyError::TooShort { len: address.len() })
}

/// The send and receive keys for a connection between two addresses.
///
/// `own` is this end's address and `peer` the other end's. The client puts its own address first
/// because the first `SecretKeySpec` goes to the `ENCRYPT_MODE` cipher and the second to the
/// `DECRYPT_MODE` one.
pub fn stream_keys(own: &str, peer: &str) -> Result<(Vec<u8>, Vec<u8>), KeyError> {
    Ok((cut(own)?.to_vec(), cut(peer)?.to_vec()))
}
