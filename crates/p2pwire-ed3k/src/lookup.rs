//! §10.4's lookup walk: the candidate set, α, the two-part stop rule, M, and the minimum walk.
//!
//! What this module does **not** do is the network: it decides *whom to ask next* and *when the
//! walk is over*, and the caller dials, parses and feeds answers back. That split is what makes
//! the stop rule testable without a live routing table.
//!
//! The rule (§10.4 step 4), in the spec's own shape:
//!
//! > Stop when both hold: the `R` closest verified candidates have all answered and no
//! > still-queryable candidate is closer to the target than the furthest of them ... at least
//! > `M` nodes answered in this lookup ... `R` and `M` count distinct node IDs: a dual-stack
//! > node's two entries are one node.
//!
//! Two "verified" facts matter and they are not the same: a candidate is **verified** when its
//! connection completed (§6.3) — seeds are, returned contacts are not until dialled — and the
//! closest set is over *verified* candidates, so an unverified contact cannot shorten it. A
//! still-unqueried candidate, verified or not, blocks the stop when it is closer than the
//! furthest of the set.
//!
//! Failed nodes never count towards `M` (§10.4: "Failed nodes don't count towards M"), while a
//! node that answers with an `Error` "doesn't count towards M, counts no failed attempt (it did
//! answer), doesn't reset the count (§10.2)". Those are three separate states here for exactly
//! that reason.

use crate::addr::{Addr, Endpoint};

/// α: how many of the closest unqueried candidates a step asks, `*(initial)*`.
pub const ALPHA: usize = 3;
/// `R` for a search `*(initial)*`.
pub const R_SEARCH: usize = 4;
/// `R` for a store `*(initial)*`.
pub const R_STORE: usize = 8;
/// `M` for a search `*(initial)*`.
pub const M_SEARCH: usize = 5;
/// `M` for a store `*(initial)*`.
pub const M_STORE: usize = 9;
/// "Queried node not answering within 5 s *(initial)*, counted from the first packet sent".
pub const QUERY_TIMEOUT_MS: u64 = 5_000;
/// "Lookup ends after 60 s *(initial)* at latest".
pub const LOOKUP_MAX_MS: u64 = 60_000;

/// What the walk is for. `R` and `M` come from it; "Lookup without operation uses the search M".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// A search for records.
    Search,
    /// A store.
    Store,
}

impl Op {
    /// `R` for this operation.
    pub fn r(self) -> usize {
        match self {
            Op::Search => R_SEARCH,
            Op::Store => R_STORE,
        }
    }
    /// `M` for this operation.
    pub fn m(self) -> usize {
        match self {
            Op::Search => M_SEARCH,
            Op::Store => M_STORE,
        }
    }
}

/// Where a candidate stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Known, dial not started.
    Unqueried,
    /// Asked, no answer yet.
    Querying,
    /// Answered.
    Answered,
    /// No answer within [`QUERY_TIMEOUT_MS`]: "failed for this lookup, counts one failed
    /// attempt (§10.2)".
    Failed,
    /// "Node answering with an `Error`: failed for this lookup too; doesn't count towards M,
    /// counts no failed attempt".
    Errored,
}

/// One candidate. A dual-stack node has two `Endpoint`s but one node ID; the walk dedupes on
/// the ID, so two entries with the same ID are one node for `R` and `M`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cand {
    /// The node's ID.
    pub node_id: [u8; 16],
    /// Where to reach it.
    pub addr: Addr,
    /// Its port.
    pub port: u16,
    /// Whether its connection has completed (§6.3). Seeds are; a returned contact is not.
    pub verified: bool,
    /// Where it stands.
    pub state: State,
    /// When it was asked, in ms since the lookup started (only while `Querying`).
    pub sent_ms: Option<u64>,
}

impl Cand {
    /// A seed from the routing table: already verified, not yet asked.
    pub fn seed(node_id: [u8; 16], addr: Addr, port: u16) -> Cand {
        Cand {
            node_id,
            addr,
            port,
            verified: true,
            state: State::Unqueried,
            sent_ms: None,
        }
    }

    /// A contact returned by an answer: not verified until its dial completes.
    pub fn returned(node_id: [u8; 16], addr: Addr, port: u16) -> Cand {
        Cand {
            node_id,
            addr,
            port,
            verified: false,
            state: State::Unqueried,
            sent_ms: None,
        }
    }
}

/// XOR distance, as the whole 16 bytes. Shorter-prefix comparisons are §10.2's business.
pub fn distance(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let mut d = [0u8; 16];
    for i in 0..16 {
        d[i] = a[i] ^ b[i];
    }
    d
}

/// One lookup walk.
#[derive(Debug)]
pub struct Lookup {
    target: [u8; 16],
    op: Op,
    now_ms: u64,
    cands: Vec<Cand>,
}

impl Lookup {
    /// "Seed candidate set with closest contacts from the routing table."
    pub fn new(target: [u8; 16], op: Op, seeds: Vec<Cand>, start_ms: u64) -> Lookup {
        Lookup {
            target,
            op,
            now_ms: start_ms,
            cands: seeds,
        }
    }

    /// The clock, advanced by the caller.
    pub fn set_now(&mut self, now_ms: u64) {
        self.now_ms = now_ms;
    }

    /// The target.
    pub fn target(&self) -> [u8; 16] {
        self.target
    }

    /// The op.
    pub fn op(&self) -> Op {
        self.op
    }

    /// The candidates, in insertion order.
    pub fn candidates(&self) -> &[Cand] {
        &self.cands
    }

    /// The R closest **verified** candidates, nearest first, one entry per node ID.
    ///
    /// "These R nodes = closest set, whether or not they said `responsible`" — so `responsible`
    /// does not enter here; it is the store verdict's business (§10.8).
    pub fn closest_set(&self) -> Vec<&Cand> {
        let mut ver: Vec<&Cand> = self.cands.iter().filter(|c| c.verified).collect();
        ver.sort_by(|a, b| {
            distance(&a.node_id, &self.target).cmp(&distance(&b.node_id, &self.target))
        });
        let mut out: Vec<&Cand> = Vec::new();
        for c in ver {
            if out.iter().any(|o| o.node_id == c.node_id) {
                continue; // a dual-stack node's second entry is the same node
            }
            out.push(c);
            if out.len() == self.op.r() {
                break;
            }
        }
        out
    }

    /// How many distinct node IDs answered. "Failed nodes don't count towards M", and an
    /// `Error` answer "doesn't count towards M" either.
    pub fn answered(&self) -> usize {
        let mut ids: Vec<[u8; 16]> = Vec::new();
        for c in self.cands.iter().filter(|c| c.state == State::Answered) {
            if !ids.contains(&c.node_id) {
                ids.push(c.node_id);
            }
        }
        ids.len()
    }

    /// Failed attempts this lookup charges (§10.2). An `Error` answer charges none.
    pub fn failed_attempts(&self) -> usize {
        self.cands
            .iter()
            .filter(|c| c.state == State::Failed)
            .count()
    }

    /// Whether a candidate can still be asked: unqueried or awaiting an answer.
    fn still_queryable(c: &Cand) -> bool {
        matches!(c.state, State::Unqueried | State::Querying)
    }

    /// Step 4's first half: the `R` closest verified candidates have all answered, and no
    /// still-queryable candidate is closer than the furthest of them.
    pub fn closest_complete(&self) -> bool {
        let set = self.closest_set();
        if set.len() < self.op.r() {
            return false; // fewer than R verified nodes exist: the set cannot be complete
        }
        if !set.iter().all(|c| c.state == State::Answered) {
            return false;
        }
        let furthest = distance(&set[set.len() - 1].node_id, &self.target);
        !self
            .cands
            .iter()
            .filter(|c| Self::still_queryable(c))
            .any(|c| distance(&c.node_id, &self.target) < furthest)
    }

    /// Step 4's second half.
    pub fn answered_enough(&self) -> bool {
        self.answered() >= self.op.m()
    }

    /// Both halves, and only both: "Stop when both hold".
    pub fn done(&self) -> bool {
        self.closest_complete() && self.answered_enough()
    }

    /// "Lookup ends after 60 s *(initial)* at latest, with the closest set it has by then."
    pub fn expired(&self) -> bool {
        self.now_ms >= LOOKUP_MAX_MS
    }

    /// Over when both halves hold or the 60 s ceiling is reached.
    pub fn over(&self) -> bool {
        self.done() || self.expired()
    }

    /// The next candidates to ask: α of the closest unqueried ones, or **one** — the closest —
    /// while the closest set is complete and `M` is not (the minimum walk).
    ///
    /// Returns empty when there is nothing left to ask or the lookup is over.
    pub fn next(&mut self, now_ms: u64) -> Vec<Cand> {
        self.set_now(now_ms);
        if self.over() {
            return Vec::new();
        }
        // The minimum walk: "requester queries the closest not-yet-queried candidate, one at a
        // time, though further from the target than the closest set".
        let want = if self.closest_complete() && !self.answered_enough() {
            1
        } else {
            ALPHA
        };
        let mut idx: Vec<usize> = (0..self.cands.len())
            .filter(|&i| self.cands[i].state == State::Unqueried)
            .collect();
        idx.sort_by(|&a, &b| {
            distance(&self.cands[a].node_id, &self.target)
                .cmp(&distance(&self.cands[b].node_id, &self.target))
        });
        idx.truncate(want);
        let mut out = Vec::new();
        for i in idx {
            self.cands[i].state = State::Querying;
            self.cands[i].sent_ms = Some(now_ms);
            out.push(self.cands[i].clone());
        }
        out
    }

    /// "Queried node not answering within 5 s *(initial)*, counted from the first packet sent":
    /// mark the overdue ones `Failed`.
    pub fn expire_queries(&mut self, now_ms: u64) -> Vec<[u8; 16]> {
        self.set_now(now_ms);
        let mut failed = Vec::new();
        for c in self.cands.iter_mut() {
            if c.state == State::Querying {
                if let Some(sent) = c.sent_ms {
                    if now_ms.saturating_sub(sent) >= QUERY_TIMEOUT_MS {
                        c.state = State::Failed;
                        failed.push(c.node_id);
                    }
                }
            }
        }
        failed
    }

    /// A node answered. The answer's contacts join the candidates, unverified, unless the node
    /// is already known (by ID **or** by address — its second family is the same node).
    pub fn on_answer(&mut self, node_id: [u8; 16], contacts: Vec<Cand>) {
        for c in self.cands.iter_mut() {
            if c.node_id == node_id && c.state != State::Answered {
                c.state = State::Answered;
                // It answered, so its connection completed: it is verified now (§6.3).
                c.verified = true;
                c.sent_ms = None;
            }
        }
        for mut k in contacts {
            k.verified = false;
            k.state = State::Unqueried;
            if self.cands.iter().any(|c| c.node_id == k.node_id) {
                continue;
            }
            self.cands.push(k);
        }
    }

    /// A node answered with an `Error`: "failed for this lookup too; doesn't count towards M,
    /// counts no failed attempt".
    pub fn on_error(&mut self, node_id: [u8; 16]) {
        for c in self.cands.iter_mut() {
            if c.node_id == node_id && c.state != State::Answered {
                c.state = State::Errored;
                c.sent_ms = None;
            }
        }
    }

    /// A dial that never completed: the contact is not verified, so it leaves the closest set
    /// and is not asked again.
    pub fn on_unreachable(&mut self, node_id: [u8; 16]) {
        for c in self.cands.iter_mut() {
            if c.node_id == node_id && c.state != State::Answered {
                c.state = State::Failed;
                c.verified = false;
                c.sent_ms = None;
            }
        }
    }
}

/// A candidate with a parsed endpoint, for callers that keep `Endpoint` rather than its parts.
pub fn cand_from_endpoint(node_id: [u8; 16], ep: &Endpoint, verified: bool) -> Cand {
    Cand {
        node_id,
        addr: ep.addr,
        port: ep.port,
        verified,
        state: State::Unqueried,
        sent_ms: None,
    }
}
