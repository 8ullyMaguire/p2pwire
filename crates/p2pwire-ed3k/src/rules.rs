//! §16's mechanism for changing a network rule:
//!
//! > **Network rules** (who counts as verified, record lifetimes, an ID puzzle) change by
//! > upgrade: a capability bit announces support, a date fixed in the spec switches enforcement.
//! > A rule receivers accept at once, only senders waiting for the date, needs no bit (7-day
//! > records, §10.3).
//!
//! Two clocks, and they are not the same clock:
//!
//! * the **date** gates everything — before it, no sender sends the new form and no receiver
//!   enforces the new rule, whatever bits either side set;
//! * the **bit** gates *pairing* — after the date, a node applies the new rule with a peer that
//!   announced support and the old rule with one that did not.
//!
//! The third clause is the special case: a rule receivers can accept from both old and new
//! senders needs no announcement, so only the date matters. The 7-day record lifetime (§10.3) is
//! that case, and [`seven_day_records`] names it rather than leaving a bare `None` at each call
//! site.

/// The 7-day record lifetime of §10.3 — the spec's own example of "a rule receivers accept at
/// once, only senders waiting for the date, needs no bit".
pub const SEVEN_DAY_RECORDS_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// One network rule that changes at a fixed date.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkRule {
    /// The bit that announces support, or `None` when receivers accept both forms.
    pub bit: Option<u32>,
    /// The date the spec fixes for enforcement, in ms since the epoch.
    pub date_ms: u64,
}

impl NetworkRule {
    /// Whether a sender may use the new form now. "only senders waiting for the date" — the bit
    /// does not let a sender start early.
    pub fn may_send(&self, now_ms: u64) -> bool {
        now_ms >= self.date_ms
    }

    /// Whether the new rule applies to a peer holding `peer_caps` now.
    ///
    /// Before the date: never. After it: always when the rule needs no announcement, otherwise
    /// only for a peer that set the bit.
    pub fn applies(&self, now_ms: u64, peer_caps: u32) -> bool {
        if now_ms < self.date_ms {
            return false;
        }
        match self.bit {
            None => true,
            Some(bit) => peer_caps & bit != 0,
        }
    }

    /// Whether this rule is announced by a capability bit at all.
    pub fn is_announced(&self) -> bool {
        self.bit.is_some()
    }
}

/// §10.3's 7-day records: the rule that needs no bit.
pub fn seven_day_records(date_ms: u64) -> NetworkRule {
    NetworkRule { bit: None, date_ms }
}

/// A rule announced by `bit` and enforced from `date_ms`.
pub fn announced(bit: u32, date_ms: u64) -> NetworkRule {
    NetworkRule {
        bit: Some(bit),
        date_ms,
    }
}
