//! Share (P2P) — the node cipher and the node-ID form.
//!
//! Share is a closed-source Japanese client; its **transport** key schedule (a 132-round
//! network over a 256-byte table at binary offset `0x132c64`, keyed from the server's port)
//! is described in the Nikkei ITpro analysis of 2007-01-22 but the constants themselves are
//! not published, so that part is **not** implemented here.
//!
//! What *is* implemented is what the network's own tooling published: the node cipher and the
//! node-ID string, from `node_applet_src.zip` (`RC6Cipher.java`, `ShareNode.java`), archived
//! from `nurs.or.jp/~nagadomi/misc/` and compiled and run as the oracle for every constant in
//! this crate's tests.
//!
//! Two facts resolve what had been recorded as a blocker:
//!
//! * The cipher's block is **16 bytes**, not four. A four-byte "Hello" is legal because the
//!   mode is **CFB-8** — one byte fed back at a time, so a message may be any length and the
//!   keystream is truncated rather than padded.
//! * The key schedule is the **standard** RC6-32/20 fill (`S[i] = P32 + i·Q32`), not a
//!   Share-specific table: the reference's `SBOX` literal is that sequence, and `init()` then
//!   mixes a 20-byte key into it the way RC6 defines.
//!
//! The reference's own `decryptECB` is marked 未テスト and does not invert — its driver prints
//! `ecb_roundtrip=0`. [`rc6::RC6::decrypt_block`] is a correct inverse and is proven by round
//! trip; the defect is recorded by [`rc6::RC6::reference_decrypt_inverts`] rather than
//! reproduced.

#![forbid(unsafe_code)]

pub mod base64;
pub mod node;
pub mod rc6;

pub use node::NodeId;

/// What can go wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShareError {
    /// The key was empty or longer than the reference's 256-byte cap.
    KeyLength {
        /// The length offered.
        got: usize,
    },
    /// A node ID was shorter than a digest and its two sum bytes.
    TooShort {
        /// The shortest accepted length.
        need: usize,
        /// The length that arrived.
        got: usize,
    },
    /// The two sum bytes did not match the length and the digest's first two bytes.
    Sum,
    /// The digest did not match the ciphertext.
    Hash,
    /// The base64 text was not decodable.
    Base64,
}
