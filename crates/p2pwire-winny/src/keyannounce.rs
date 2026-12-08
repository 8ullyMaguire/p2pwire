//! Tag 11, the key announce — the one body in the artefact where **both** ends are in the
//! trunk, which makes its offsets evidence rather than inference:
//!
//! * writer `mf_CMainControl_0890` (`71/CMainControl.cpp:5255`)
//! * reader `mf_CMainControl_0900` (`:5279`)
//! * guard in the receive dispatcher (`:4192`)
//!
//! ```text
//! local_25[0] = 11;
//! *local_23      = local_00->m_int_unk32;      // *(int *)(local_25+1)
//! *(local_23+1)  = local_16;                   // *(int *)(local_25+5)
//! *(local_23+2)  = local_21;                   // *(int *)(local_25+9)
//! memcpy(local_23+3, local_14->m_hash_tabun, 16);
//! *((unsigned int *)(local_23+7)) = local_14->m_uint_unk13;
//! mf_CMainControl_0370(local_05, local_25, 33);
//! ```
//!
//! and the reader, which names the fields by what it does with them: `arg_2` is compared
//! against zero and `arg_3` counts blocks, so they are the block's index and count.
//!
//! Two things a tidy codec would not reproduce:
//!
//! * The writer packs its words at offsets **1, 5 and 9** — unpacked, one byte after the
//!   tag and then three bytes apart. `memcpy(local_23+3, …)` and `*(local_23+7)` confirm
//!   the same arithmetic from the other side.
//! * The dispatcher guards `len >= 32` but the writer emits **33** bytes, so the last word
//!   is read one byte past what the guard approved. [`MIN_GUARD`] is that number and
//!   [`parse`] requires the real length, because reading the claimed word from bytes that
//!   are not there is what the artefact does and what this crate will not.

use crate::WinnyError;

/// The message's tag.
pub const TAG: u8 = 11;
/// What `mf_CMainControl_0890` asks `mf_CMainControl_0370` to send.
pub const WIRE_LEN: usize = 33;
/// What the receive dispatcher checks before calling the handler: `local_03 < 32`.
pub const MIN_GUARD: usize = 32;
/// The hash's field.
pub const HASH_LEN: usize = 16;

/// A key announce.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KeyAnnounce {
    /// `m_int_unk32`, written at offset 1.
    pub unk32: u32,
    /// `m_int_unk31`, written at offset 5. The reader compares it against zero, so it is
    /// the first block the announce covers.
    pub unk31: u32,
    /// `m_int_unk30`, written at offset 9. The reader loops `0..arg_3` over it, so it is
    /// how many blocks the announce covers.
    pub unk30: u32,
    /// `m_hash_tabun`, at offset 13.
    pub hash: [u8; HASH_LEN],
    /// `m_uint_unk13`, at offset 29.
    pub unk13: u32,
}

impl KeyAnnounce {
    /// The thirty-three bytes `mf_CMainControl_0370` sends.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(WIRE_LEN);
        out.push(TAG);
        out.extend_from_slice(&self.unk32.to_le_bytes());
        out.extend_from_slice(&self.unk31.to_le_bytes());
        out.extend_from_slice(&self.unk30.to_le_bytes());
        out.extend_from_slice(&self.hash);
        out.extend_from_slice(&self.unk13.to_le_bytes());
        out
    }

    /// Read one, requiring the length its writer emits and the tag its reader dispatches on.
    pub fn parse(bytes: &[u8]) -> Result<KeyAnnounce, WinnyError> {
        if bytes.len() < WIRE_LEN {
            return Err(WinnyError::Truncated {
                need: WIRE_LEN,
                got: bytes.len(),
            });
        }
        if bytes[0] != TAG {
            return Err(WinnyError::WrongTag {
                want: TAG,
                got: bytes[0],
            });
        }
        let mut hash = [0u8; HASH_LEN];
        hash.copy_from_slice(&bytes[13..29]);
        Ok(KeyAnnounce {
            unk32: u32::from_le_bytes(bytes[1..5].try_into().unwrap()),
            unk31: u32::from_le_bytes(bytes[5..9].try_into().unwrap()),
            unk30: u32::from_le_bytes(bytes[9..13].try_into().unwrap()),
            hash,
            unk13: u32::from_le_bytes(bytes[29..33].try_into().unwrap()),
        })
    }
}
