//! Tag 5 — the BBS port announcement.
//!
//! Written from inside the tag-0 handler (`71/CMainControl.cpp:3705`):
//!
//! ```text
//! char *local_07 = ((struct_wk_0780 *)gbuf_recvbuf)->data;
//! gbuf_recvbuf[0] = 5;
//! *((int *)local_07) = m_port_bbsaccept_;
//! mf_CMainControl_0370(arg_0, gbuf_recvbuf, 5);
//! ```
//!
//! and read at `:4137`:
//!
//! ```text
//! if (! (local_04!=5||local_03<4) ) {
//!     local_02->SetBbsPort(*((int *)local_18));
//!     local_19 = mf_CMainControl_0560(&local_02->m_ipaddr3, local_02->m_port1);
//!     m_hostArray[local_19].m_flgIsBBSNode_8 = true;
//! }
//! ```
//!
//! Five bytes: the tag and the port. [`MIN_GUARD`] is 4 — the guard's own number — and
//! because `local_03` counts the tag that is a three-byte body against a four-byte read,
//! the same one-byte shortfall as tags 11 and 24.
//!
//! Nothing bounds the port here. `SetBbsPort` takes the word as it arrives, so unlike tag
//! 4's referral (which the receiver drops outside `1..=32767`) any value travels unchanged.

use crate::WinnyError;

/// The message's tag.
pub const TAG: u8 = 5;
/// The port's four bytes.
pub const BODY_LEN: usize = 4;
/// The dispatcher's floor: `local_03 < 4`, which counts the tag.
pub const MIN_GUARD: usize = 4;

/// A BBS port announcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BbsPort {
    /// `m_port_bbsaccept_`, written as one word and read without a bound.
    pub port: u32,
}

impl BbsPort {
    /// Five bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(BODY_LEN + 1);
        out.push(TAG);
        out.extend_from_slice(&self.port.to_le_bytes());
        out
    }

    /// Read one.
    pub fn parse(bytes: &[u8]) -> Result<Self, WinnyError> {
        if bytes.is_empty() {
            return Err(WinnyError::Truncated { need: 1, got: 0 });
        }
        if bytes[0] != TAG {
            return Err(WinnyError::WrongTag {
                want: TAG,
                got: bytes[0],
            });
        }
        if bytes.len() < BODY_LEN + 1 {
            return Err(WinnyError::Truncated {
                need: BODY_LEN + 1,
                got: bytes.len(),
            });
        }
        Ok(BbsPort {
            port: u32::from_le_bytes(bytes[1..5].try_into().unwrap()),
        })
    }
}
