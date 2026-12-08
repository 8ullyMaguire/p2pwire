//! Tags 24, 26 and 27 — a 16-byte hash with a four-byte word after it.
//!
//! ```text
//! /* the dispatcher, `71/CMainControl.cpp:4257`, `:4285`, `:4294` */
//! if (! (local_04!=24||local_03<17) ) { ... }     // the ask:   guard 17
//! if (! (local_04!=26||local_03<20) ) { ... }     // the verdict: guard 20
//! if (! (local_04!=27||local_03<20) ) { ... }     // the answer:  guard 20
//! ```
//!
//! All three read the same twenty-byte body — `memcpy` of sixteen, then
//! `*((int *)(d+16))` — so [`BODY_LEN`] is 20 and the wire is 21. Tags 26 and 27 guard
//! the body exactly. **Tag 24 guards 17**, three bytes short of the word it then reads;
//! [`MIN_GUARD_ANSWERED`] records that, and [`HashVerdict::parse`] requires the full body
//! because reading three bytes past a received buffer is what the artefact does and what
//! this crate will not.
//!
//! Tag 24 is the only direction that answers: it looks the hash up and replies with tag
//! 27 carrying **the same hash** and `!(lookup == 0) ? 1 : 0` (`:4262`). Tags 26 and 27
//! are received as booleans — `... != 0` — but the word is kept raw here rather than
//! folded, because the handlers' reading of it is one bit and the message carries four
//! bytes.

use crate::WinnyError;

/// The ask: "do you have this hash?"
pub const TAG_ASK: u8 = 24;
/// The verdict: a peer's statement about a hash.
pub const TAG_VERDICT: u8 = 26;
/// The answer to [`TAG_ASK`], echoing its hash.
pub const TAG_ANSWER: u8 = 27;
/// Sixteen-byte hash plus a four-byte word.
pub const BODY_LEN: usize = 20;
/// The hash's length.
pub const HASH_LEN: usize = 16;
/// What tags 26 and 27 check: the body.
pub const MIN_GUARD_VERDICT: usize = BODY_LEN;
/// What tag 24 checks: the body minus three, though it reads a word at 16.
pub const MIN_GUARD_ANSWERED: usize = 17;

/// A hash and the word that follows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HashVerdict {
    /// The hash, unchanged from whichever message carried it.
    pub hash: [u8; HASH_LEN],
    /// The word at body offset 16. `1`/`0` from [`TAG_ANSWER`], arbitrary otherwise; the
    /// handlers treat it as a boolean but the field is four bytes.
    pub verdict: u32,
}

impl HashVerdict {
    /// The twenty-one bytes for `tag`.
    pub fn encode(&self, tag: u8) -> Vec<u8> {
        let mut out = Vec::with_capacity(BODY_LEN + 1);
        out.push(tag);
        out.extend_from_slice(&self.hash);
        out.extend_from_slice(&self.verdict.to_le_bytes());
        out
    }

    /// Read one, requiring the full body of any of the three tags.
    pub fn parse(bytes: &[u8]) -> Result<Self, WinnyError> {
        if bytes.len() < BODY_LEN + 1 {
            return Err(WinnyError::Truncated {
                need: BODY_LEN + 1,
                got: bytes.len(),
            });
        }
        let tag = bytes[0];
        if tag != TAG_ASK && tag != TAG_VERDICT && tag != TAG_ANSWER {
            return Err(WinnyError::WrongTag {
                want: TAG_VERDICT,
                got: tag,
            });
        }
        let mut hash = [0u8; HASH_LEN];
        hash.copy_from_slice(&bytes[1..17]);
        Ok(HashVerdict {
            hash,
            verdict: u32::from_le_bytes(bytes[17..21].try_into().unwrap()),
        })
    }
}
