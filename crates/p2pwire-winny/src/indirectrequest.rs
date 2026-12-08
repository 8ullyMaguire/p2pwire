//! Tag 25 — an indirect request: a masked address, a port, a hash and a name.
//!
//! ```text
//! /* the writer, `71/CMainControl.cpp:9766` */
//! gbuf20000_hatena01[0] = 25;
//! *((int *)(local_00 + 4)) = arg_0->m_portno_1__;
//! ny_addrcrypter(&local_01, arg_0->m_ipaddr_1__);
//! memcpy(local_00, &local_01, 4);
//! memcpy(local_00 + 8, arg_0->m_hash_tabun, 16);
//! strcpy(local_00 + 24, arg_1);
//! mf_CMainControl_0370(local_02, gbuf20000_hatena01, strlen(arg_1) + 25);
//!
//! /* the dispatcher, `:4270` */
//! if (! (local_04!=25||local_03<25) ) {
//!     this->mf_CMainControl_1490(arg_0, *((int *)(local_30+4)), local_30,
//!                                local_30+8, local_30+24);
//! }
//! ```
//!
//! ## The address is masked here
//!
//! `ny_addrcrypter` is called on the way out. Tags 22 and 23 in this same file copy
//! `m_ipaddr3` octet by octet and never call it (row 39); tag 25 does. The two sites agree
//! on **what** the function is and disagree on **whether to call it**, so this module reuses
//! [`crate::query::masked_addr`] instead of carrying a second transcription.
//!
//! ## The name is not terminated on the wire
//!
//! `strcpy` writes `strlen + 1` bytes at body 24, but the length sent is `strlen + 25` — the
//! tag, the twenty-four fixed bytes and the name, **without** the NUL. The receiver then
//! `strcpy`s from body 24 and reads past the end of the message into whatever the receive
//! buffer holds next. Tag 17's text body has the same shape (`2898e6c`); this is the second
//! site, found independently.
//!
//! ## The guard admits a message with no name byte at all
//!
//! `local_03 < 25` is a twenty-four-byte body, so `local_30 + 24` addresses the first byte
//! after the message — and `strcpy` starts there. [`MIN_GUARD`] is that number, [`MIN_NAME`]
//! is zero because the artefact's own bound is zero, and [`MAX_NAME`] is the crate's stated
//! limit in place of an unbounded copy.

use crate::query::masked_addr;
use crate::WinnyError;

/// The message's tag.
pub const TAG: u8 = 25;
/// The address, the port and the hash, before the name.
pub const FIXED_PREFIX: usize = 24;
/// The dispatcher's floor: `local_03 < 25`, which counts the tag.
pub const MIN_GUARD: usize = 25;
/// The shortest name the guard leaves room for: none.
pub const MIN_NAME: usize = 0;
/// The receive buffer is `gbuf20000_hatena`, 0x20000 bytes; the crate states the room left
/// for a name rather than copying without a bound.
pub const MAX_NAME: usize = 0x2_0000 - 1 - FIXED_PREFIX;

/// An indirect request for a named file at a masked address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndirectRequest {
    /// Body 0 — the address, **masked** by `ny_addrcrypter`.
    pub address: [u8; 4],
    /// Body 4 — `m_portno_1__`.
    pub port: u32,
    /// Body 8 — `m_hash_tabun`, sixteen bytes.
    pub hash: [u8; 16],
    /// Body 24 — the name, sent without a terminator.
    pub name: Vec<u8>,
}

impl IndirectRequest {
    /// The handler the dispatcher calls, shared with tag 24.
    pub const HANDLER: &'static str = "mf_CMainControl_1490";

    /// The message: address masked on the way out, name copied without a NUL.
    ///
    /// Fallible because the artefact's `strcpy` is not: a name longer than the receive
    /// buffer leaves room for would be written past it, so the crate names the limit
    /// ([`MAX_NAME`]) instead of reproducing an overflow.
    pub fn encode(&self) -> Result<Vec<u8>, WinnyError> {
        if self.name.len() > MAX_NAME {
            return Err(WinnyError::TooLong {
                limit: MAX_NAME,
                got: self.name.len(),
            });
        }
        let mut out = Vec::with_capacity(self.name.len() + 1 + FIXED_PREFIX);
        out.push(TAG);
        out.extend_from_slice(&masked_addr(self.address));
        out.extend_from_slice(&self.port.to_le_bytes());
        out.extend_from_slice(&self.hash);
        out.extend_from_slice(&self.name);
        Ok(out)
    }

    /// `strlen(arg_1) + 25` — the name plus twenty-five, with no terminator counted.
    pub fn wire_len(&self) -> usize {
        self.name.len() + 1 + FIXED_PREFIX
    }

    /// Read one. The address arrives masked and is returned **as it arrived**; unmasking is
    /// [`crate::query::masked_addr`]'s own inverse and is not applied here, because the
    /// artefact's receiver does not apply it either before handing the bytes on.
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
        let need = 1 + FIXED_PREFIX;
        if bytes.len() < need {
            return Err(WinnyError::Truncated {
                need,
                got: bytes.len(),
            });
        }
        Ok(IndirectRequest {
            address: bytes[1..5].try_into().unwrap(),
            port: u32::from_le_bytes(bytes[5..9].try_into().unwrap()),
            hash: bytes[9..25].try_into().unwrap(),
            name: bytes[25..].to_vec(),
        })
    }
}

/// The fixed prefix's length, as a call so a reader does not have to trust a constant.
pub fn fixed_prefix() -> usize {
    FIXED_PREFIX
}

/// Whether a name field carries its own terminator. The artefact never writes one.
pub fn is_terminated(name: &[u8]) -> bool {
    name.last() == Some(&0)
}
