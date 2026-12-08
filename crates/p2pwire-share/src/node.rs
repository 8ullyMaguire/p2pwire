//! Share's node-ID form: the string an initial node publishes for itself.
//!
//! ```text
//! /* ShareNode.java */
//! final byte[] SHARE_NODE_KEY = { 0x9E,0xED,0x11,0x7C, ... ,0x09,0x4D,0x3A,0x09 };   // 20 bytes
//!
//! public String encode() {
//!     hostByte = getHost().getBytes();
//!     address  = new byte[hostByte.length + 2];
//!     address[0] = (byte)(port & 0xff);
//!     address[1] = (byte)((port & 0xff00) >> 8);
//!     System.arraycopy(hostByte, 0, address, 2, hostByte.length);
//!
//!     rc6.encryptCFB(address, enc);
//!     digest = sha1.digest(enc);
//!
//!     node[0..20]   = digest;
//!     node[20]      = (byte)(address.length ^ digest[0]);
//!     node[21]      = digest[1];
//!     node[22..]    = enc;
//!     return shareBase64Encode(node);        // `=` stripped
//! }
//! ```
//!
//! So the address is `[port little-endian][host bytes]` — **not** a terminated string, and the
//! host is whatever `getHost()` returns, which for a node ID is a dotted quad or a name. The
//! ciphertext is CFB-8 over that, the digest is SHA-1 **of the ciphertext** (not of the
//! plaintext — the opposite of what a naive reading of "hash of the node" would suggest), and
//! the two bytes between digest and ciphertext are `len ^ digest[0]` and `digest[1]`, a cheap
//! length check that also binds two digest bytes.
//!
//! A fresh [`NodeId`] is encrypted from a zero IV, so the same address always produces the same
//! string — the format is deterministic, with no nonce.

use sha1::{Digest, Sha1};

use crate::base64;
use crate::rc6::Cfb8;
use crate::ShareError;

/// The key `ShareNode.java` fixes for the node cipher. It is the same for every node, so the
/// node ID's confidentiality comes from what it does not contain, not from this.
pub const KEY: [u8; 20] = [
    0x9E, 0xED, 0x11, 0x7C, 0x85, 0xCD, 0x12, 0x8A, 0x63, 0xAF, 0x45, 0x9B, 0x96, 0xD6, 0xFB, 0x8F,
    0x09, 0x4D, 0x3A, 0x09,
];
/// SHA-1's digest length.
pub const DIGEST_LEN: usize = 20;
/// The digest and the two sum bytes.
pub const PREFIX_LEN: usize = DIGEST_LEN + 2;

/// A node's published identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeId {
    /// Whatever `getHost()` returns — a dotted quad in every real case.
    pub host: String,
    /// The port, carried little-endian in the address's first two bytes.
    pub port: u16,
}

impl NodeId {
    /// `[port LE][host bytes]`, before encryption.
    pub fn address(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + self.host.len());
        out.extend_from_slice(&self.port.to_le_bytes());
        out.extend_from_slice(self.host.as_bytes());
        out
    }

    /// The address, encrypted with a fresh CFB-8 context — a zero IV every time.
    pub fn ciphertext(&self) -> Vec<u8> {
        let mut enc = self.address();
        Cfb8::new(&KEY)
            .expect("the fixed key is twenty valid bytes")
            .encrypt(&mut enc);
        enc
    }

    /// `[digest 20][len ^ d0][d1][ciphertext]`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let enc = self.ciphertext();
        let digest = Sha1::digest(&enc);
        let mut out = Vec::with_capacity(PREFIX_LEN + enc.len());
        out.extend_from_slice(&digest);
        out.push((enc.len() as u8) ^ digest[0]);
        out.push(digest[1]);
        out.extend_from_slice(&enc);
        out
    }

    /// The published string: base64 of [`NodeId::to_bytes`] with `=` stripped.
    pub fn encode(&self) -> String {
        base64::encode(&self.to_bytes())
    }

    /// Read one, checking the sum bytes and then the digest in that order — which is the
    /// order the reference checks them, so a corrupted sum reports [`ShareError::Sum`] and a
    /// corrupted ciphertext reports [`ShareError::Hash`].
    pub fn from_bytes(raw: &[u8]) -> Result<NodeId, ShareError> {
        if raw.len() < PREFIX_LEN + 1 {
            return Err(ShareError::TooShort {
                need: PREFIX_LEN + 1,
                got: raw.len(),
            });
        }
        let digest = &raw[..DIGEST_LEN];
        let enc = &raw[PREFIX_LEN..];
        if raw[DIGEST_LEN] != (enc.len() as u8) ^ digest[0] || raw[DIGEST_LEN + 1] != digest[1] {
            return Err(ShareError::Sum);
        }
        if Sha1::digest(enc).as_slice() != digest {
            return Err(ShareError::Hash);
        }
        let mut address = enc.to_vec();
        Cfb8::new(&KEY)
            .expect("the fixed key is twenty valid bytes")
            .decrypt(&mut address);
        if address.len() < 2 {
            return Err(ShareError::TooShort {
                need: 2,
                got: address.len(),
            });
        }
        let port = u16::from_le_bytes([address[0], address[1]]);
        let host = String::from_utf8_lossy(&address[2..]).into_owned();
        Ok(NodeId { host, port })
    }

    /// Read the published string.
    pub fn decode(text: &str) -> Result<NodeId, ShareError> {
        NodeId::from_bytes(&base64::decode(text)?)
    }
}
