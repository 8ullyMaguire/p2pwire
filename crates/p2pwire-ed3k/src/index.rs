//! §11's index-node client rules: the redial backoff, the keepalive interval, how many other
//! index nodes a search may ask, and the one refusal an index node's own publisher bound must
//! use.
//!
//! The redial rule is the sharp part (§11 **Redial**):
//!
//! > No redial of an index node sooner than 30 s *(initial)* after the connection ended or a dial
//! > failed; wait doubles after each failed try, up to 10 min *(initial)*. A connection open 60 s
//! > *(initial)* resets the wait to 30 s; one ending sooner, even after a completed handshake, is
//! > a failed try. A longer `retry_after` (§5.6) wins.
//!
//! Three details are easy to get wrong and are pinned here: the doubling applies to the *next*
//! gap (the first retry is at 30 s, the second at 60 s); a connection that completed a handshake
//! but closed before 60 s is still a **failed try**; and `retry_after` can only lengthen the
//! wait, never shorten it — "a longer `retry_after` wins" is a floor, not an assignment.

/// "No redial of an index node sooner than 30 s *(initial)*".
pub const REDIAL_MIN_MS: u64 = 30_000;
/// "wait doubles after each failed try, up to 10 min *(initial)*".
pub const REDIAL_MAX_MS: u64 = 600_000;
/// "A connection open 60 s *(initial)* resets the wait to 30 s".
pub const REDIAL_RESET_MS: u64 = 60_000;
/// Index node's `max_idle_timeout`.
pub const IDLE_TIMEOUT_MS: u64 = 300_000;
/// PING every 60 s "while holding a relay reservation there or not `open` in the connection's
/// family".
pub const PING_KEEPING_MS: u64 = 60_000;
/// PING every 240 s otherwise.
pub const PING_OPEN_MS: u64 = 240_000;
/// "each interval randomly varied by up to 10 % *(initial)*".
pub const PING_JITTER_PCT: u64 = 10;
/// "A searcher MAY also ask up to 3 *(initial)* other index nodes of its list per search".
pub const SEARCH_OTHER_INDEX_MAX: usize = 3;

/// The redial state of one index node in a client's list.
#[derive(Debug, Clone)]
pub struct Redial {
    /// The gap that applies to the NEXT redial.
    wait_ms: u64,
    /// When the next dial is allowed.
    next_at_ms: u64,
}

impl Default for Redial {
    fn default() -> Self {
        Redial::new()
    }
}

impl Redial {
    /// A node never tried: dial now.
    pub fn new() -> Redial {
        Redial {
            wait_ms: REDIAL_MIN_MS,
            next_at_ms: 0,
        }
    }

    /// The gap that applies to the next redial.
    pub fn wait_ms(&self) -> u64 {
        self.wait_ms
    }

    /// When the next dial may start.
    pub fn next_at_ms(&self) -> u64 {
        self.next_at_ms
    }

    /// Whether a dial may start now.
    pub fn may_dial(&self, now_ms: u64) -> bool {
        now_ms >= self.next_at_ms
    }

    /// The next gap: doubling, capped at `REDIAL_MAX_MS`.
    fn grown(&self) -> u64 {
        (self.wait_ms * 2).min(REDIAL_MAX_MS)
    }

    /// A dial failed. "Wait doubles after each failed try."
    pub fn on_dial_failed(&mut self, now_ms: u64) {
        self.next_at_ms = now_ms + self.wait_ms;
        self.wait_ms = self.grown();
    }

    /// The connection ended after being open `open_for_ms`.
    ///
    /// "A connection open 60 s *(initial)* resets the wait to 30 s; one ending sooner, even after
    /// a completed handshake, is a failed try."
    pub fn on_closed(&mut self, now_ms: u64, open_for_ms: u64) {
        if open_for_ms >= REDIAL_RESET_MS {
            self.wait_ms = REDIAL_MIN_MS;
        }
        self.next_at_ms = now_ms + self.wait_ms;
        if open_for_ms < REDIAL_RESET_MS {
            self.wait_ms = self.grown();
        }
    }

    /// "A longer `retry_after` (§5.6) wins" — it can only push the next dial later.
    pub fn note_retry_after(&mut self, now_ms: u64, retry_after_ms: u64) {
        let floor = now_ms + retry_after_ms;
        if floor > self.next_at_ms {
            self.next_at_ms = floor;
        }
    }
}

/// The keepalive interval a client uses on an index-node connection.
///
/// "Client wanting such a connection kept PINGs every 60 s *(initial)* while holding a relay
/// reservation there or not `open` in the connection's family (so its NAT keeps the mapping),
/// else every 240 s *(initial)*".
pub fn ping_interval_ms(holding_relay_or_not_open: bool) -> u64 {
    if holding_relay_or_not_open {
        PING_KEEPING_MS
    } else {
        PING_OPEN_MS
    }
}

/// Apply up to ±[`PING_JITTER_PCT`] to an interval. `jitter_pct` is the drawn value, clamped.
pub fn jittered_ms(interval_ms: u64, jitter_pct: i64) -> u64 {
    let pct = jitter_pct.clamp(-(PING_JITTER_PCT as i64), PING_JITTER_PCT as i64);
    let mut out = interval_ms as i64 * (100 + pct) / 100;
    if out < 0 {
        out = 0;
    }
    out as u64
}

/// Whether a search may ask `n` additional index nodes of its list.
pub fn may_ask_other_index_nodes(n: usize) -> bool {
    n <= SEARCH_OTHER_INDEX_MAX
}

/// What an index node says about a record its own publisher bound refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnBound {
    /// "A record beyond it is `REJECTED`, not `BUSY`: the node has room."
    Rejected,
    /// What it must NOT be.
    Busy,
}

/// §11 **Limits over all targets**: a record past the node's per-publisher bound is `REJECTED`.
///
/// `held` counts records this publisher holds over <em>all</em> targets and kinds — the bound
/// exists because per-target limits do not bound what one publisher can make a node hold.
pub fn own_bound_refusal(held: usize, bound: usize) -> Option<OwnBound> {
    if held >= bound {
        Some(OwnBound::Rejected)
    } else {
        None
    }
}
