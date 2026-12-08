//! Two messages that are one byte and nothing else.
//!
//! ```text
//! /* mf_CMainControl_0840, `71/CMainControl.cpp:4755` */
//! local_01 = 16;
//! mf_CMainControl_0370(local_00, &local_01, 1);
//!
//! /* the dispatcher, `:4186` */
//! if (! (local_04!=16||local_03!=1) ) { mf_CMainControl_0860(arg_0); continue; }
//!
//! /* `:6160`, after the referral loop */
//! local_12[0] = 31;
//! mf_CMainControl_0370(local_01, local_12, 1);
//! ```
//!
//! ```text
//! /* the dispatcher, `:4178` */
//! if (! (local_04!=10||local_03!=1) ) { mf_CMainControl_0850(arg_0); continue; }
//! ```
//!
//! **Tags 10 and 16 are the same request with one gate between them.** `mf_CMainControl_0850`
//! (`:4770`) and `mf_CMainControl_0860` (`:4783`) are otherwise identical bodies: each checks
//! the host index and the link, then calls `1110` on an up-connection or `1120` otherwise,
//! with an empty name. They differ in exactly two ways — `0860` requires
//! `m_flg_IsJoiningBBSCluster_` and passes `true` as the last argument where `0850` passes
//! `false`. So tag 10 is "send me a query" accepted from anyone, and tag 16 the same request
//! that only a peer joining a BBS cluster honours.
//!
//! **Tag 16 is the proof of what `local_03` counts.** Every other guard in this dispatcher
//! is a `<`, which cannot tell "length including the tag" from "length of the body". This
//! one is `local_03 != 1` — exactly one — against a writer that sends exactly one byte, the
//! tag. If `local_03` were the body's length the branch could never run at all. Every
//! shortfall recorded elsewhere in this crate (tag 11's 32, tag 24's 17, tag 5's 4) reads
//! "one byte short" only because of what this branch demonstrates.
//!
//! **Tag 31 has no reader.** It ends a run of referrals, and `local_04 == 31` occurs nowhere
//! in `CMainControl.cpp`. [`Control::parse`] refuses it with [`crate::WinnyError::NoReader`]
//! rather than inventing a handler the artefact does not have; [`Control::reader`] returns
//! `None` for the same reason.

use crate::WinnyError;

/// "Send me a query", without the cluster gate: read at `:4178` by `mf_CMainControl_0850`,
/// which passes `false` as its last argument.
pub const TAG_SOLICIT_QUERY_PLAIN: u8 = 10;
/// "Send me a query", only while joining a BBS cluster: read at `:4186` by
/// `mf_CMainControl_0860`, which requires `m_flg_IsJoiningBBSCluster_` and passes `true`.
pub const TAG_SOLICIT_QUERY: u8 = 16;
/// End of a referral run: one byte, and no handler exists.
pub const TAG_END_OF_REFERRALS: u8 = 31;
/// The two tags that are exactly one byte long.
pub const CONTROL_TAGS: [u8; 3] = [
    TAG_SOLICIT_QUERY_PLAIN,
    TAG_SOLICIT_QUERY,
    TAG_END_OF_REFERRALS,
];

/// A one-byte control message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    /// [`TAG_SOLICIT_QUERY_PLAIN`], read by `mf_CMainControl_0850`.
    SolicitQueryPlain,
    /// [`TAG_SOLICIT_QUERY`], read by `mf_CMainControl_0860`.
    SolicitQuery,
    /// [`TAG_END_OF_REFERRALS`], written after a referral loop and read by nothing.
    EndOfReferrals,
}

impl Control {
    /// The one byte.
    pub fn encode(&self) -> Vec<u8> {
        vec![self.tag()]
    }

    /// The tag.
    pub fn tag(&self) -> u8 {
        match self {
            Control::SolicitQueryPlain => TAG_SOLICIT_QUERY_PLAIN,
            Control::SolicitQuery => TAG_SOLICIT_QUERY,
            Control::EndOfReferrals => TAG_END_OF_REFERRALS,
        }
    }

    /// The message's length on the wire: one.
    pub fn wire_len(&self) -> usize {
        1
    }

    /// The body's length: none.
    pub fn body_len(&self) -> usize {
        0
    }

    /// The boolean each handler passes to `1110`/`1120` — `true` only for the cluster-gated
    /// tag 16, `false` for tag 10, and `None` where no handler exists.
    pub fn bbs_flag(&self) -> Option<bool> {
        match self {
            Control::SolicitQueryPlain => Some(false),
            Control::SolicitQuery => Some(true),
            Control::EndOfReferrals => None,
        }
    }

    /// Whether the handler tests `m_flg_IsJoiningBBSCluster_` before acting. `0860` does;
    /// `0850` does not, and that single gate is the whole difference between the two tags.
    pub fn requires_bbs_cluster(&self) -> bool {
        matches!(self, Control::SolicitQuery)
    }

    /// The handler the dispatcher calls, when one exists.
    pub fn reader(&self) -> Option<&'static str> {
        match self {
            Control::SolicitQueryPlain => Some("mf_CMainControl_0850"),
            Control::SolicitQuery => Some("mf_CMainControl_0860"),
            Control::EndOfReferrals => None,
        }
    }

    /// Read one, requiring the single byte and a tag that has a handler.
    pub fn parse(bytes: &[u8]) -> Result<Control, WinnyError> {
        if bytes.is_empty() {
            return Err(WinnyError::Truncated { need: 1, got: 0 });
        }
        if bytes.len() != 1 {
            return Err(WinnyError::TooLong {
                limit: 1,
                got: bytes.len(),
            });
        }
        match bytes[0] {
            TAG_SOLICIT_QUERY_PLAIN => Ok(Control::SolicitQueryPlain),
            TAG_SOLICIT_QUERY => Ok(Control::SolicitQuery),
            TAG_END_OF_REFERRALS => Err(WinnyError::NoReader { tag: bytes[0] }),
            other => Err(WinnyError::WrongTag {
                want: TAG_SOLICIT_QUERY,
                got: other,
            }),
        }
    }
}

/// Whether a buffer is exactly one byte, the shape the `local_03 != 1` guard tests for.
pub fn is_one_byte(bytes: &[u8]) -> bool {
    bytes.len() == 1
}
