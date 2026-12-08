//! Tag 3 — the node introduces itself: address, port, DDNS name, three cluster words.
//!
//! `mf_CMainControl_0690` (`71/CMainControl.cpp:3738`) writes:
//!
//! ```text
//! local_12[0] = 3;
//! *((int *)(local_06+4)) = m_port_accept_;                 // body 4..8
//! *local_06 = ip.b1; *(local_06+1) = ip.b2; ...            // body 0..4
//! local_08 = 12;
//! strcpy(local_06+local_08, m_str_DDNSname.c_str());       // body 12..
//! local_09 = strlen(m_str_DDNSname.c_str());
//! *(local_06+8) = *((unsigned char *)(&local_09));         // body 8: the low byte
//! local_08 += local_09;
//! for (i in 0..3) {
//!     local_09 = strlen(m_sz_clusterword[i]); if (local_09 > 100) local_09 = 100;
//!     local_06[i+9] = local_09;                            // body 9, 10, 11
//!     memcpy(local_06+local_08, m_sz_clusterword[i], local_09);
//!     local_08 += local_09;
//! }
//! mf_CMainControl_0370(arg_0, local_12, local_08+1);
//! ```
//!
//! and the receiver (`:4129`) reads the same offsets: an `int` port at body 4, the name's
//! length at body 8, the name at body 12, then three `memcpy`s of `*((local_10+9)+i)` bytes.
//!
//! Two defects to record rather than smooth:
//!
//! * **The guard admits two bytes fewer than the fixed prefix.** `local_03 < 12` passes an
//!   eleven-byte body — indices 0..10 — while the reader touches body 11 for the third
//!   cluster length and body 12 for the name's first byte. [`MIN_GUARD`] is that 12.
//! * **The name's length is the low byte of an `int`.** A 256-byte name writes `0`, so the
//!   receiver reads no name and then takes the name's own bytes as cluster lengths.
//!   [`SelfIntroduction::encode`] refuses that instead of reproducing it, and refuses any
//!   name whose length would not fit one byte.
//!
//! Nothing here is checked against the message length by the receiver: the name is `memcpy`'d
//! straight out of the buffer. [`SelfIntroduction::parse`] checks everything, because a
//! decoder that reads past its buffer is not a decoder.

use crate::WinnyError;

/// The message's tag.
pub const TAG: u8 = 3;
/// The part before any variable-length data: address, port, three length bytes, and the
/// name-length byte — body 0..12.
pub const BODY_FIXED: usize = 12;
/// The dispatcher's floor: `local_03 < 12`, which counts the tag.
pub const MIN_GUARD: usize = 12;
/// Where the name's length byte sits in the body.
pub const NAME_LEN_OFFSET: usize = 8;
/// The writer caps each cluster word at a hundred bytes (`if (local_09>100) local_09=100`).
pub const MAX_CLUSTER: usize = 100;
/// A name's length must fit the single byte at [`NAME_LEN_OFFSET`].
pub const MAX_NAME: usize = 255;

/// A tag-3 self-introduction.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SelfIntroduction {
    /// `m_ipaddr3`, four octets, plain.
    pub addr: [u8; 4],
    /// `m_port_accept_`, four bytes.
    pub port: u32,
    /// `m_str_DDNSname`.
    pub ddns: Vec<u8>,
    /// `m_sz_clusterword[0..3]`.
    pub cluster: [Vec<u8>; 3],
}

impl SelfIntroduction {
    /// The message the writer produces.
    ///
    /// Refuses a name over [`MAX_NAME`] bytes — the artefact would write a wrapped length —
    /// and caps each cluster word at [`MAX_CLUSTER`] the way the writer does.
    pub fn encode(&self) -> Result<Vec<u8>, WinnyError> {
        if self.ddns.len() > MAX_NAME {
            return Err(WinnyError::TooLong {
                limit: MAX_NAME,
                got: self.ddns.len(),
            });
        }
        let cap = |w: &Vec<u8>| -> Vec<u8> { w[..w.len().min(MAX_CLUSTER)].to_vec() };
        let cluster: [Vec<u8>; 3] = [cap(&self.cluster[0]), cap(&self.cluster[1]), cap(&self.cluster[2])];
        let mut out = Vec::with_capacity(BODY_FIXED + 1 + self.ddns.len() + 300);
        out.push(TAG);
        out.extend_from_slice(&self.addr);
        out.extend_from_slice(&self.port.to_le_bytes());
        out.push(self.ddns.len() as u8);
        for w in &cluster {
            out.push(w.len() as u8);
        }
        out.extend_from_slice(&self.ddns);
        for w in &cluster {
            out.extend_from_slice(w);
        }
        Ok(out)
    }

    /// Read one, checking every length against the buffer.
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
        if bytes.len() < BODY_FIXED + 1 {
            return Err(WinnyError::Truncated {
                need: BODY_FIXED + 1,
                got: bytes.len(),
            });
        }
        let body = &bytes[1..];
        let mut addr = [0u8; 4];
        addr.copy_from_slice(&body[..4]);
        let port = u32::from_le_bytes(body[4..8].try_into().unwrap());
        let name_len = body[NAME_LEN_OFFSET] as usize;
        let lens = [body[9] as usize, body[10] as usize, body[11] as usize];
        let mut at = BODY_FIXED;
        if body.len() < at + name_len {
            return Err(WinnyError::Truncated {
                need: at + name_len + 1,
                got: bytes.len(),
            });
        }
        let ddns = body[at..at + name_len].to_vec();
        at += name_len;
        let mut cluster: [Vec<u8>; 3] = Default::default();
        for (i, len) in lens.iter().enumerate() {
            if body.len() < at + len {
                return Err(WinnyError::Truncated {
                    need: at + len + 1,
                    got: bytes.len(),
                });
            }
            cluster[i] = body[at..at + len].to_vec();
            at += len;
        }
        Ok(SelfIntroduction {
            addr,
            port,
            ddns,
            cluster,
        })
    }
}
