//! Tags 22 and 23, the address rendezvous.
//!
//! One message shape, two directions, and the same nine bytes either way:
//!
//! ```text
//! /* the grant branch of mf_CMainControl_0470, `71/CMainControl.cpp:4962` */
//! local_16[0] = 22;
//! local_13 = (unsigned char *)(local_16 + 1);
//! *local_13            = (m_hostArray + arg_2)->m_ipaddr3.b1;
//! *(local_13 + 1)      = (m_hostArray + arg_2)->m_ipaddr3.b2;
//! *(local_13 + 2)      = (m_hostArray + arg_2)->m_ipaddr3.b3;
//! *(local_13 + 3)      = (m_hostArray + arg_2)->m_ipaddr3.b4;
//! *((int *)(local_13 + 4)) = m_hostArray[arg_2].m_port1;
//! mf_CMainControl_0370(local_11, local_16, 9);
//! ```
//!
//! and tag 23 identically, carrying `m_hostArray[local_11]`. The receive dispatcher
//! (`:4233`, `:4244`) guards both at `local_03 < 8`, takes the address as
//! `(_in_addr *)local_24` and the port as `*((int *)(local_24 + 4))`, and answers by
//! registering the peer as a transfer link and marking it a down-connection.
//!
//! The nine bytes are the tag plus two four-byte fields, so [`BODY_LEN`] is 8 and
//! [`WIRE_LEN`] is 9; the guard's number is the body's because `local_03` includes the tag
//! (`mf_CMainControl_0370` writes its `len` argument as the frame length and copies that
//! many bytes beginning with the tag).
//!
//! The address is **not** masked here. `mf_CMainControl_0470` copies `m_ipaddr3`'s octets
//! straight into the buffer and never calls `ny_addrcrypter`, in contrast with the eleven
//! other sites in the same file that do. The mask is on [`crate::masked_addr`] and belongs
//! to the message types that use it; applying it here would be an invented step.

use crate::WinnyError;

/// The grant: the sender tells the receiver where it is.
pub const TAG_GRANT: u8 = 22;
/// The request: the sender tells the receiver where *it* is, symmetrically.
pub const TAG_REQUEST: u8 = 23;
/// The body: four address octets and a four-byte port.
pub const BODY_LEN: usize = 8;
/// The message: the tag plus the body.
pub const WIRE_LEN: usize = BODY_LEN + 1;
/// What the dispatcher checks before reading a body.
pub const MIN_GUARD: usize = BODY_LEN;

/// A rendezvous address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rendezvous {
    /// `m_ipaddr3`, four octets, transmitted plain.
    pub addr: [u8; 4],
    /// `m_port1`, four bytes. The port itself fits in two; the field does not.
    pub port: u32,
}

impl Rendezvous {
    /// The nine bytes for `tag`, which must be [`TAG_GRANT`] or [`TAG_REQUEST`].
    pub fn encode(&self, tag: u8) -> Vec<u8> {
        let mut out = Vec::with_capacity(WIRE_LEN);
        out.push(tag);
        out.extend_from_slice(&self.addr);
        out.extend_from_slice(&self.port.to_le_bytes());
        out
    }

    /// Read one, from either tag.
    pub fn parse(bytes: &[u8]) -> Result<Self, WinnyError> {
        if bytes.len() < WIRE_LEN {
            return Err(WinnyError::Truncated {
                need: WIRE_LEN,
                got: bytes.len(),
            });
        }
        if bytes[0] != TAG_GRANT && bytes[0] != TAG_REQUEST {
            return Err(WinnyError::WrongTag {
                want: TAG_GRANT,
                got: bytes[0],
            });
        }
        Ok(Rendezvous {
            addr: [bytes[1], bytes[2], bytes[3], bytes[4]],
            port: u32::from_le_bytes(bytes[5..9].try_into().unwrap()),
        })
    }

    /// The tag this message arrived with, when read from a buffer.
    pub fn tag(bytes: &[u8]) -> Option<u8> {
        bytes.first().copied().filter(|t| *t == TAG_GRANT || *t == TAG_REQUEST)
    }
}
