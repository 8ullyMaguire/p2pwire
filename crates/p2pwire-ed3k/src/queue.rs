//! §12.5's queue arithmetic: how long a cause for an early return is worth, how long an entry
//! lives, how long a slot lasts and when it is taken away, and the number of slots.
//!
//! The scheduler itself — which downloader is offered the next free slot, whom the uploader dials
//! and when — is not here; this module is the part with numbers in it, so a caller can be checked
//! against the spec without a network.
//!
//! Two clauses are easy to read backwards and are pinned by the tests:
//!
//! > An uploader SHOULD transfer 16 MiB *(initial)* (4 pieces) to a downloader, and serve it at
//! > least 1 min *(initial)*, whichever ends later, before taking the slot away
//!
//! "Whichever ends later" means the turn is over only when **both** are satisfied — a fast
//! downloader with 16 MiB done at 10 s keeps its slot for the remaining 50 s.
//!
//! > An uploader SHOULD take the slot away after 1 h *(initial)* even if less was sent
//!
//! which is a cap on the same turn, not a second condition: `elapsed >= 1 h` ends it whatever the
//! byte count.

/// A cause for an early return is worth "at most once per 30 min *(initial)*".
pub const EARLY_RETURN_BUDGET_MS: u64 = 30 * 60 * 1000;
/// "Entry kept until 30 min *(initial)* after the come-back time it was told, then removed."
pub const ENTRY_KEEP_AFTER_COME_BACK_MS: u64 = 30 * 60 * 1000;
/// `recheck`'s lower clamp: "A value from 1 to 1,799 reads as 1,800".
pub const RECHECK_MIN: u32 = 1_800;
/// `recheck`'s upper clamp: "above 14,400 as 14,400".
pub const RECHECK_MAX: u32 = 14_400;
/// "SHOULD transfer 16 MiB *(initial)* (4 pieces)".
pub const SLOT_BYTES: u64 = 16 * 1024 * 1024;
/// "and serve it at least 1 min *(initial)*".
pub const SLOT_MIN_SERVE_MS: u64 = 60 * 1000;
/// "take the slot away after 1 h *(initial)* even if less was sent".
pub const SLOT_MAX_MS: u64 = 60 * 60 * 1000;
/// "A slot with no outstanding range for 30 s *(initial)* is taken away."
pub const SLOT_NO_RANGE_MS: u64 = 30 * 1000;
/// "no byte of a `Block` arriving for 60 s *(initial)*".
pub const STALL_MS: u64 = 60 * 1000;
/// The same rule in a paid turn or on a hoster proxy stream: 15 min *(initial)*.
pub const STALL_PAID_MS: u64 = 15 * 60 * 1000;
/// "uploader holds the slot 30 s *(initial)* for a new file stream".
pub const HOLD_MS: u64 = 30 * 1000;
/// "every 30 min *(initial)* as a **ping**".
pub const PING_MS: u64 = 30 * 60 * 1000;
/// The downloader answers a ping "within 30 s *(initial)*".
pub const PING_ANSWER_MS: u64 = 30 * 1000;
/// "It SHOULD offer at least 2 *(initial)* slots."
pub const MIN_SLOTS: usize = 2;
/// "each slot gets ~9 KiB/s to 5 MiB/s *(initial)*".
pub const SLOT_RATE_MIN: u64 = 9 * 1024;
/// The other end of the same range.
pub const SLOT_RATE_MAX: u64 = 5 * 1024 * 1024;

/// `recheck` as a downloader must read it: 0 stays 0, anything from 1 to 1,799 becomes 1,800, and
/// anything above 14,400 becomes 14,400.
pub fn clamp_recheck(value: u32) -> u32 {
    if value == 0 {
        0
    } else {
        value.clamp(RECHECK_MIN, RECHECK_MAX)
    }
}

/// When an entry is removed, given the come-back time the uploader told the downloader.
pub fn entry_removed_at_ms(come_back_seconds: u32) -> u64 {
    u64::from(come_back_seconds) * 1000 + ENTRY_KEEP_AFTER_COME_BACK_MS
}

/// Whether a downloader may use another cause for an early return now.
pub fn may_return_early(last_return_ms: Option<u64>, now_ms: u64) -> bool {
    match last_return_ms {
        None => true,
        Some(last) => now_ms.saturating_sub(last) >= EARLY_RETURN_BUDGET_MS,
    }
}

/// Whether a slot's normal turn is over: 16 MiB **and** 1 min, "whichever ends later".
pub fn slot_turn_over(bytes_sent: u64, served_ms: u64) -> bool {
    bytes_sent >= SLOT_BYTES && served_ms >= SLOT_MIN_SERVE_MS
}

/// Whether the 1 h cap takes the slot away regardless of what was sent.
pub fn slot_capped(served_ms: u64) -> bool {
    served_ms >= SLOT_MAX_MS
}

/// Whether a slot with nothing outstanding for this long is taken away.
pub fn slot_idle_expired(no_range_ms: u64) -> bool {
    no_range_ms >= SLOT_NO_RANGE_MS
}

/// Whether a slot that is sending nothing has stalled: 60 s normally, 15 min in a paid turn or on
/// a hoster proxy stream.
pub fn stalled(no_byte_ms: u64, paid_or_proxied: bool) -> bool {
    if paid_or_proxied {
        no_byte_ms >= STALL_PAID_MS
    } else {
        no_byte_ms >= STALL_MS
    }
}

/// Whether an unreachable downloader has run out of offers: "After a second failure it gets no
/// further offers."
pub fn offers_exhausted(failures: usize) -> bool {
    failures >= 2
}

/// Whether an uploader's slot count sits in the rate the spec asks for: each slot should get
/// ~9 KiB/s to 5 MiB/s, and there should be at least [`MIN_SLOTS`].
pub fn slot_count_ok(slots: usize) -> bool {
    slots >= MIN_SLOTS
}

/// Whether a slot's share of the upload rate is in the range the spec names.
pub fn slot_rate_ok(rate: u64) -> bool {
    (SLOT_RATE_MIN..=SLOT_RATE_MAX).contains(&rate)
}
