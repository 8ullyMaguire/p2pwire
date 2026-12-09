//! §10.2's routing table: which bucket, who may enter, and when a contact is dropped.
//!
//! Three rules here are easy to get subtly wrong and all three are pinned by fixtures:
//!
//! * **Bucket `i` shares exactly `i` leading bits** with the own routing ID — so a contact
//!   with the SAME routing ID shares 128 and has no bucket, because the table has
//!   `0..=127`.
//! * **Entry is gated twice**: a node enters a family's table "only if it set `ROUTER` and
//!   its `Hello` on a connection of that family says `nat = 1`". A contact learned from a
//!   `KadAnswer` "waits for such a `Hello`", which is why the gate is not a parser rule.
//! * **One retry only.** The second attempt is 5 min after the first failure, and a
//!   failure that arrives BEFORE then "counts as the first, not as a second" — the rule
//!   that stops two concurrent lookups from emptying a small table in a minute.
//!
//! The offline machine at the end of this file is the other half of the same section: it
//! exists so that "my uplink died" is not read as "every contact is gone".

use std::collections::BTreeSet;

/// §10.2: "Buckets of K = 10 *(initial)* verified contacts".
pub const K: usize = 10;
/// §10.2: "Bucket i (0..127)".
pub const BUCKETS: usize = 128;
/// §10.2: "At most half a bucket, 5 of K = 10 *(initial)*, may be dialled-in".
pub const DIALED_IN_MAX: usize = K / 2;
/// §10.2: "Contact dropped after two failed attempts in a row".
pub const DROP_AFTER: u32 = 2;
/// §10.2: "Second attempt 5 min *(initial)* after the first failed".
pub const RETRY_AFTER_SECS: u64 = 5 * 60;
/// §10.2: "A contact unverified for 60 min *(initial)* is reconnected and sent a `KadRequest`".
pub const UNVERIFIED_RECONNECT_SECS: u64 = 60 * 60;
/// §10.2: "A bucket no lookup touched for 60 min *(initial)* gets a lookup".
pub const BUCKET_TOUCH_SECS: u64 = 60 * 60;
/// §10.2 **Own network down**: "once, for ≥ 2 min *(initial)*, no connection of that family
/// completed".
pub const OFFLINE_SILENCE_SECS: u64 = 2 * 60;
/// §10.2: "dials or requests to nodes of ≥ 4 *(initial)* different sites ... failed".
pub const OFFLINE_FAILED_SITES: usize = 4;

/// Which bucket a contact's routing ID falls in, or `None` when it is the own ID itself.
///
/// §10.2: "Bucket i (0..127) of a family holds the contacts whose routing ID shares exactly
/// i leading bits with the own routing ID of that family". Two equal IDs share 128 bits and
/// there is no bucket 128.
pub fn bucket_of(own: &[u8; 16], contact: &[u8; 16]) -> Option<usize> {
    let a = u128::from_be_bytes(*own);
    let b = u128::from_be_bytes(*contact);
    let shared = (a ^ b).leading_zeros() as usize;
    if shared >= BUCKETS {
        None
    } else {
        Some(shared)
    }
}

/// §10.2: "A node enters a family's table only if it set `ROUTER` and its `Hello` on a
/// connection of that family says `nat = 1`."
pub fn may_enter(is_router: bool, nat: u8) -> bool {
    is_router && nat == 1
}

/// One table entry: "Entry = one (node ID, endpoint) pair".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The contact's node ID.
    pub node_id: [u8; 16],
    /// Its routing ID in this family (§6.3), which is what the bucket is computed from.
    pub routing_id: [u8; 16],
    /// §10.2 **Contacts that dialled in**: "the node first verified it on a connection the
    /// contact opened".
    pub dialed_in: bool,
    /// The endpoint observed on its connection, address and port — "not its `Hello` port".
    pub endpoint: u64,
}

/// Why an insertion was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// The contact's routing ID is the own one: no bucket.
    OwnId,
    /// The node did not set `ROUTER` or its `Hello` says `nat != 1`.
    NotRouterOpen,
    /// K contacts in that bucket.
    BucketFull,
    /// §10.2: "At most half a bucket, 5 of K = 10, may be dialled-in; a further one is not
    /// inserted."
    DialedInQuota,
}

/// A family's routing table.
#[derive(Debug)]
pub struct Table {
    /// `BUCKETS` buckets.
    pub buckets: [Vec<Entry>; BUCKETS],
}

impl Default for Table {
    /// `[Vec<Entry>; 128]` is past the array sizes `Default` is implemented for, so the
    /// empty table is spelled out.
    fn default() -> Table {
        Table {
            buckets: std::array::from_fn(|_| Vec::new()),
        }
    }
}

impl Table {
    /// An empty table.
    pub fn new() -> Table {
        Table {
            buckets: std::array::from_fn(|_| Vec::new()),
        }
    }

    /// How many dialled-in contacts a bucket holds.
    fn dialed_in(&self, bucket: usize) -> usize {
        self.buckets[bucket].iter().filter(|e| e.dialed_in).count()
    }

    /// Insert, applying both gates. §10.2 says the limits "hold for table contacts at all
    /// times", so a refusal is a refusal and not a replacement.
    pub fn insert(
        &mut self,
        own_id: &[u8; 16],
        entry: Entry,
        is_router: bool,
        nat: u8,
    ) -> Result<usize, Refused> {
        if !may_enter(is_router, nat) {
            return Err(Refused::NotRouterOpen);
        }
        let bucket = bucket_of(own_id, &entry.routing_id).ok_or(Refused::OwnId)?;
        if self.buckets[bucket].len() >= K {
            return Err(Refused::BucketFull);
        }
        if entry.dialed_in && self.dialed_in(bucket) >= DIALED_IN_MAX {
            return Err(Refused::DialedInQuota);
        }
        self.buckets[bucket].push(entry);
        Ok(bucket)
    }

    /// Remove one entry by node ID, wherever it sits. Returns whether it was there.
    pub fn remove(&mut self, node_id: &[u8; 16]) -> bool {
        for b in &mut self.buckets {
            if let Some(at) = b.iter().position(|e| e.node_id == *node_id) {
                b.remove(at);
                return true;
            }
        }
        false
    }

    /// Every entry, for assertions.
    pub fn len(&self) -> usize {
        self.buckets.iter().map(|b| b.len()).sum()
    }

    /// Whether the table holds nothing.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// §10.2: when the own routing ID changes, "the family's entries are re-bucketed under
    /// the new one: placed again oldest first (time of insertion) under the bucket,
    /// dialled-in and diversity limits; one that no longer fits is removed."
    ///
    /// `entries` is the whole table's contents in insertion order — the caller keeps that
    /// order because the table itself does not (it buckets).
    pub fn rebucket(&mut self, own_id: &[u8; 16], entries: Vec<Entry>) -> Vec<Entry> {
        self.buckets = std::array::from_fn(|_| Vec::new());
        let mut dropped = Vec::new();
        for e in entries {
            let Some(bucket) = bucket_of(own_id, &e.routing_id) else {
                dropped.push(e);
                continue;
            };
            if self.buckets[bucket].len() >= K {
                dropped.push(e);
                continue;
            }
            if e.dialed_in && self.dialed_in(bucket) >= DIALED_IN_MAX {
                dropped.push(e);
                continue;
            }
            self.buckets[bucket].push(e);
        }
        dropped
    }
}

/// §10.2 **Maintenance**: "A contact unverified for 60 min *(initial)* is reconnected and
/// sent a `KadRequest`".
pub fn needs_reconnect(last_verified: u64, now: u64) -> bool {
    now.saturating_sub(last_verified) >= UNVERIFIED_RECONNECT_SECS
}

/// §10.2 **Maintenance**: "A bucket no lookup touched for 60 min *(initial)* gets a lookup
/// for a random ID in its range."
pub fn bucket_needs_lookup(last_touched: u64, now: u64) -> bool {
    now.saturating_sub(last_touched) >= BUCKET_TOUCH_SECS
}

/// What to do with a contact after an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Nothing happens.
    Keep,
    /// §10.2: "Contact dropped after two failed attempts in a row".
    Drop,
    /// §10.2: while the family is offline, "the node counts no failed attempt there and
    /// drops no contact".
    Held,
}

/// One contact's failure accounting (§10.2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Failures {
    /// Failures counted in a row.
    pub count: u32,
    /// When the first of them happened.
    pub first_at: Option<u64>,
}

impl Failures {
    /// A failure or a completed connection, at `now`.
    ///
    /// * A first failure counts.
    /// * A failure **before** `RETRY_AFTER_SECS` after the first "counts as the first, not as
    ///   a second" — so it neither advances the count nor moves the retry window.
    /// * A failure at or after that window is the second attempt and drops the contact.
    pub fn failed(&mut self, now: u64) -> Verdict {
        match self.first_at {
            None => {
                self.count = 1;
                self.first_at = Some(now);
                Verdict::Keep
            }
            Some(first) if now.saturating_sub(first) < RETRY_AFTER_SECS => {
                // "One retry only: further failures before then count as the first."
                Verdict::Keep
            }
            Some(_) => {
                self.count = DROP_AFTER;
                Verdict::Drop
            }
        }
    }

    /// A `KadAnswer` counting no failed attempt: "Only a `KadAnswer` counting no failed
    /// attempt resets the count".
    pub fn clean_answer(&mut self) {
        self.count = 0;
        self.first_at = None;
    }

    /// An `Error`, and a completed connection, neither of which resets: "an `Error` neither
    /// counts nor resets; a completed connection does not reset".
    pub fn neither(&mut self) -> Verdict {
        Verdict::Keep
    }
}

/// §10.2 **Own network down**, for one family.
#[derive(Debug, Default)]
pub struct FamilyHealth {
    /// When a connection completed or a datagram unmasked (§4.5 steps 1–2).
    pub last_ok: Option<u64>,
    /// Sites whose dials or requests failed since the last one.
    pub failed_sites: BTreeSet<u64>,
    /// Whether the family is currently offline.
    pub offline: bool,
    /// A contact whose second failure is waiting for the next connection.
    pub held_drop: Option<[u8; 16]>,
}

impl FamilyHealth {
    /// A family that has just seen a completed connection or an unmasked datagram.
    ///
    /// §10.2: "Offline ends at the first such connection or datagram." A held drop is applied
    /// at that moment — "it drops the contact at the next such connection or datagram" — and
    /// the failed sites counted before it are void.
    pub fn observe_ok(&mut self, now: u64) -> Option<[u8; 16]> {
        self.last_ok = Some(now);
        self.offline = false;
        self.failed_sites.clear();
        self.held_drop.take()
    }

    /// A connection or datagram that did not complete, from `site`. Returns whether the node
    /// is offline now.
    pub fn observe_failure(&mut self, site: u64, now: u64) -> bool {
        self.failed_sites.insert(site);
        self.offline = self.compute_offline(now);
        if self.offline {
            // "void if the node goes offline first": a held drop never lands.
            self.held_drop = None;
        }
        self.offline
    }

    /// §10.2: offline "once, for ≥ 2 min, no connection of that family completed ... while
    /// dials or requests to nodes of ≥ 4 different sites ... failed in it since the last one".
    pub fn compute_offline(&self, now: u64) -> bool {
        if self.failed_sites.len() < OFFLINE_FAILED_SITES {
            return false;
        }
        match self.last_ok {
            // A family that never had a successful datagram: the silence started when the
            // first failure was recorded, which the caller has stamped as `now`, so it has not
            // been 2 min yet.
            None => false,
            Some(ok) => now.saturating_sub(ok) >= OFFLINE_SILENCE_SECS,
        }
    }

    /// Record a failure against a contact, honouring the offline and held rules.
    ///
    /// While offline nothing is counted and nothing is dropped. A second attempt that arrives
    /// while the "≥ 4 sites" condition is met but the silence is not yet 2 min is **held**,
    /// not counted: it drops at the next connection or datagram, and is void if the node goes
    /// offline first.
    pub fn contact_failed(
        &mut self,
        node_id: [u8; 16],
        failures: &mut Failures,
        now: u64,
    ) -> Verdict {
        if self.offline {
            return Verdict::Held;
        }
        let first = failures.first_at;
        let verdict = failures.failed(now);
        if verdict == Verdict::Drop {
            // "A second failed attempt in a row with no such connection or datagram of that
            // family since the first is held, not counted." The test is the ABSENCE of a
            // success since the FIRST failure — not the number of sites, which is the offline
            // rule's own threshold.
            let no_success_since = match (self.last_ok, first) {
                (None, _) => true,
                (Some(ok), Some(first)) => ok <= first,
                (Some(_), None) => false,
            };
            if no_success_since {
                self.held_drop = Some(node_id);
                return Verdict::Held;
            }
        }
        verdict
    }
}
