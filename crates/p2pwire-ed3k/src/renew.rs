//! §10.4's renewal arithmetic: when a target is stored again, which targets ride along in a
//! batch's `also`, when a target earns its own lookup, and the wait between the re-stores an own
//! address change sets off.
//!
//! The numbers (§10.4 **Storing many source records**):
//!
//! > **Deadline.** Each target is stored again at most 4 h *(initial)* after its last successful
//! > store, so every record is renewed before its 5 h end.
//!
//! > those whose distance to the target is smaller than the target's distance to the set's
//! > furthest node, at most 256 *(initial)*, in sorted order; left out: a target stored
//! > successfully less than 2 h *(initial)* ago, and one waiting for its own lookup
//!
//! > Target that fewer than 4 *(initial)* nodes answered `STORED` gets its own lookup, unless the
//! > others answered `REJECTED` or `OLDER` (any other node would too). `DECLINED` is not such an
//! > answer: one node's policy. `BUSY` is transient: no reason for own lookup
//!
//! > First re-store at once; each further one waits 10 min *(initial)* after the last, the wait
//! > doubling per re-store up to 4 h *(initial)*, back to 10 min after 4 h without a change.
//!
//! `DECLINED` forcing a lookup while `BUSY` does not is the one asymmetry here that is a policy
//! choice by the spec, not an arithmetic consequence: a decline is one node's policy, so another
//! node may well say yes; busy is transient, so asking elsewhere buys nothing. `Answer` is
//! therefore an enum with both variants, and the test asserts the pair separately.

/// "stored again at most 4 h *(initial)* after its last successful store".
pub const RENEW_AFTER_MS: u64 = 4 * 3600 * 1000;
/// "so every record is renewed before its 5 h end".
pub const RECORD_LIFETIME_MS: u64 = 5 * 3600 * 1000;
/// "at most 256 *(initial)*" targets in a batch's `also`.
pub const BATCH_ALSO_MAX: usize = 256;
/// "left out: a target stored successfully less than 2 h *(initial)* ago".
pub const BATCH_SKIP_STORED_WITHIN_MS: u64 = 2 * 3600 * 1000;
/// "Target that fewer than 4 *(initial)* nodes answered `STORED`".
pub const OWN_LOOKUP_STORED_MIN: usize = 4;
/// "MAY send that record to up to 4 *(initial)* more responsible nodes".
pub const FURTHER_STORES_MAX: usize = 4;
/// "each further one waits 10 min *(initial)* after the last".
pub const RESTORE_FIRST_WAIT_MS: u64 = 10 * 60 * 1000;
/// "up to 4 h *(initial)*".
pub const RESTORE_MAX_WAIT_MS: u64 = 4 * 3600 * 1000;

/// When a target's next store is due.
pub fn renew_due_ms(last_success_ms: u64) -> u64 {
    last_success_ms + RENEW_AFTER_MS
}

/// Whether a target is due for renewal now — and with [`RECORD_LIFETIME_MS`] the deadline must
/// land strictly before the record's end, or the record dies between two stores.
pub fn renew_due(now_ms: u64, last_success_ms: u64) -> bool {
    now_ms >= renew_due_ms(last_success_ms)
}

/// What a node answered to a store request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// `STORED`.
    Stored,
    /// `REJECTED` — "any other node would too".
    Rejected,
    /// `OLDER` — the node already holds a fresher one.
    Older,
    /// `DECLINED` — "one node's policy", so another node may say yes.
    Declined,
    /// `BUSY` — "transient: no reason for own lookup".
    Busy,
    /// A responsible node that would not take it, or one that is not responsible for the target.
    NotTaking,
}

/// "Target that fewer than 4 nodes answered `STORED` gets its own lookup, unless the others
/// answered `REJECTED` or `OLDER` ... `BUSY` is transient: no reason for own lookup".
pub fn needs_own_lookup(answers: &[Answer]) -> bool {
    let stored = answers.iter().filter(|a| **a == Answer::Stored).count();
    if stored >= OWN_LOOKUP_STORED_MIN {
        return false;
    }
    // No other answer at all: the store simply did not reach four nodes, and nothing refused it.
    // The spec's exception is "unless THE OTHERS answered REJECTED or OLDER", which is about the
    // refusals, not about a silent shortfall — taking it vacuously would leave such a target with
    // no retry mechanism at all, and the deadline below is exactly that mechanism.
    if answers.iter().all(|a| *a == Answer::Stored) {
        return true;
    }
    // Anything the spec did not excuse forces the lookup. Rejected, Older and Busy are excused:
    // any other node would answer the same, or the target keeps its deadline until BUSY passes.
    answers.iter().any(|a| {
        !matches!(
            a,
            Answer::Stored | Answer::Rejected | Answer::Older | Answer::Busy
        )
    })
}

/// Whether a batch may still send the record to `n` further nodes in this round: "up to 4 more
/// responsible nodes ... One round: ≤ 4 asked once".
pub fn further_allowed(n: usize) -> bool {
    n <= FURTHER_STORES_MAX
}

/// The wait before the next re-store after an own address change.
///
/// `restores` is how many re-stores this burst has already done (`0` before the first);
/// `since_last_change_ms` is the time since the change that started the burst. "First re-store at
/// once; each further one waits 10 min after the last, the wait doubling per re-store up to 4 h,
/// back to 10 min after 4 h without a change."
pub fn restore_wait_ms(restores: usize, since_last_change_ms: u64) -> u64 {
    if restores == 0 {
        return 0; // at once
    }
    if since_last_change_ms >= RESTORE_MAX_WAIT_MS {
        return RESTORE_FIRST_WAIT_MS; // quiet for 4 h: the burst is over, start again at 10 min
    }
    // 10 min, 20, 40 ... capped at 4 h.
    let shift = (restores - 1).min(8) as u32;
    RESTORE_FIRST_WAIT_MS
        .saturating_mul(1u64 << shift)
        .min(RESTORE_MAX_WAIT_MS)
}

/// One target offered for a batch's `also`.
#[derive(Debug, Clone, Copy)]
pub struct Candidate {
    /// The target.
    pub target: [u8; 16],
    /// When it was last stored successfully, if ever.
    pub stored_at_ms: Option<u64>,
    /// Whether it is waiting for its own lookup (step 4).
    pub awaiting_own_lookup: bool,
}

/// §10.4 step 3's `also` list.
///
/// Keeps a candidate when its distance to `target` is **smaller** than `target`'s distance to
/// `furthest` (the closest set's furthest member), it was not stored within the last 2 h, and it
/// is not waiting for its own lookup. Sorted by distance to `target`, at most
/// [`BATCH_ALSO_MAX`].
pub fn batch_also(
    target: [u8; 16],
    furthest: [u8; 16],
    candidates: &[Candidate],
    now_ms: u64,
) -> Vec<[u8; 16]> {
    let radius = dst(&target, &furthest);
    let mut kept: Vec<([u8; 16], [u8; 16])> = candidates
        .iter()
        .filter(|c| !c.awaiting_own_lookup)
        .filter(|c| match c.stored_at_ms {
            Some(at) => now_ms.saturating_sub(at) >= BATCH_SKIP_STORED_WITHIN_MS,
            None => true,
        })
        .map(|c| (c.target, dst(&c.target, &target)))
        .filter(|(_, d)| *d < radius)
        .collect();
    kept.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)));
    kept.into_iter()
        .take(BATCH_ALSO_MAX)
        .map(|(t, _)| t)
        .collect()
}

/// XOR distance between two targets.
fn dst(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let mut d = [0u8; 16];
    for i in 0..16 {
        d[i] = a[i] ^ b[i];
    }
    d
}
