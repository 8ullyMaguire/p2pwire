//! Tag 4 — a node referral. Up to thirty of them per message.
//!
//! `mf_CMainControl_09xx` (`71/CMainControl.cpp:6130`) writes one per referred host, inside
//! a loop that breaks after thirty:
//!
//! ```text
//! local_12[0] = 4;
//! memcpy(local_07, local_06, 4);                  // body 0..4: the address
//! *((int *)(local_07+4))  = local_05->m_port1;    // body 4..8
//! *((int *)(local_07+8))  = local_05->m_port2;    // body 8..12
//! *((int *)(local_07+13)) = local_05->m_int_lineSpeed;   // body 13..17 — unaligned
//! local_07[12] = (unsigned char)(local_05->m_flgIsBBSNode_8 ? 1 : 0);
//! local_08 = 20;
//! for (i in 0..3) {
//!     if (isBbs) local_07[17+i] = 0;
//!     else { n = strlen(cluster[i]); if (n>100) n=100; local_07[17+i]=n; memcpy(local_07+local_08, ...); local_08 += n; }
//! }
//! mf_CMainControl_0370(local_01, local_12, local_08+1);
//! if (++local_02 > 30) break;
//! ```
//!
//! **The linespeed is at body 13.** A flag byte sits at 12 and the word begins at the next
//! byte, so the four bytes straddle the natural boundary that a decoder would assume. The
//! receiver (`:4138`) reads `*((int *)(arg_0+13))` and so agrees — but this is the field
//! most likely to be transcribed wrongly, which is why [`LINESPEED_OFFSET`] is a constant
//! and the test asserts what a decoder reading offset 16 would get instead.
//!
//! **The guard is `local_03 < 20` and the fixed prefix is twenty bytes of body** — so
//! `local_03` counting the tag means the guard admits nineteen bytes of body, one short of
//! the cluster lengths at 17..20 and two short of the writer's own `local_08 = 20` start.
//!
//! The ports: the receiver drops a referral whose port is `<= 0` or `> 32767` and clamps a
//! bad BBS port to zero rather than refusing the referral. [`Referral::encode`] refuses the
//! first and clamps the second, matching which of the two the artefact tolerates.

use crate::WinnyError;

/// The message's tag.
pub const TAG: u8 = 4;
/// The fixed prefix: address, two ports, a flag, a linespeed and three length bytes.
pub const NODE_FIXED: usize = 20;
/// The dispatcher's floor: `local_03 < 20`, counting the tag.
pub const MIN_GUARD: usize = 20;
/// The linespeed's body offset — immediately after the one-byte flag.
pub const LINESPEED_OFFSET: usize = 13;
/// The three cluster-length bytes.
pub const NAME_LEN_OFFSET: usize = 17;
/// The sender caps each cluster word at a hundred bytes.
pub const MAX_CLUSTER: usize = 100;
/// The sender stops after thirty referrals in one message.
pub const MAX_PER_MESSAGE: usize = 30;
/// The receiver's port bound: above this the referral is dropped.
pub const MAX_PORT: u32 = 32_767;

/// One referred node.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Referral {
    /// The node's address.
    pub addr: [u8; 4],
    /// `m_port1`. Must be 1..=32767 for the receiver to keep it.
    pub port: u32,
    /// `m_port2`, the BBS port. Clamped to zero when out of range.
    pub bbs_port: u32,
    /// `m_flgIsBBSNode_8`, written as one byte.
    pub is_bbs_node: u8,
    /// `m_int_lineSpeed`, at body 13.
    pub linespeed: u32,
    /// `m_sz_clusterword[0..3]`.
    pub cluster: [Vec<u8>; 3],
}

impl Referral {
    /// The message the writer produces for one referral.
    ///
    /// Refuses a port the receiver would drop, and clamps the BBS port the way the receiver
    /// does. A BBS node's cluster words are not written at all.
    pub fn encode(&self) -> Result<Vec<u8>, WinnyError> {
        if self.port == 0 || self.port > MAX_PORT {
            return Err(WinnyError::BadPort { port: self.port });
        }
        let bbs_port = if self.bbs_port > MAX_PORT { 0 } else { self.bbs_port };
        let mut out = vec![0u8; NODE_FIXED + 1];
        out[0] = TAG;
        out[1..5].copy_from_slice(&self.addr);
        out[5..9].copy_from_slice(&self.port.to_le_bytes());
        out[9..13].copy_from_slice(&bbs_port.to_le_bytes());
        out[13] = self.is_bbs_node;
        out[14..18].copy_from_slice(&self.linespeed.to_le_bytes());
        if self.is_bbs_node != 0 {
            return Ok(out);
        }
        for (i, w) in self.cluster.iter().enumerate() {
            let n = w.len().min(MAX_CLUSTER);
            out[1 + NAME_LEN_OFFSET + i] = n as u8;
            out.extend_from_slice(&w[..n]);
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
        if bytes.len() < NODE_FIXED + 1 {
            return Err(WinnyError::Truncated {
                need: NODE_FIXED + 1,
                got: bytes.len(),
            });
        }
        let body = &bytes[1..];
        let mut addr = [0u8; 4];
        addr.copy_from_slice(&body[..4]);
        let port = u32::from_le_bytes(body[4..8].try_into().unwrap());
        let bbs_port = u32::from_le_bytes(body[8..12].try_into().unwrap());
        let is_bbs_node = body[12];
        let linespeed = u32::from_le_bytes(
            body[LINESPEED_OFFSET..LINESPEED_OFFSET + 4].try_into().unwrap(),
        );
        let lens = [
            body[NAME_LEN_OFFSET] as usize,
            body[NAME_LEN_OFFSET + 1] as usize,
            body[NAME_LEN_OFFSET + 2] as usize,
        ];
        let mut cluster: [Vec<u8>; 3] = Default::default();
        if is_bbs_node != 0 {
            return Ok(Referral {
                addr,
                port,
                bbs_port,
                is_bbs_node,
                linespeed,
                cluster,
            });
        }
        let mut at = NODE_FIXED;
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
        Ok(Referral {
            addr,
            port,
            bbs_port,
            is_bbs_node,
            linespeed,
            cluster,
        })
    }
}
