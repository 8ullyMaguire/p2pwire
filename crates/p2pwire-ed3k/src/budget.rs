//! §4.6's connection budget: who gets refused, who gets banned, and how long.
//!
//! The table is short and the consequences are not symmetric:
//!
//! ```text
//! Counted per                            New per minute  When exceeded
//! node ID                                10              node ID banned 24 h
//! host address (IPv4 /32, IPv6 /64)      30              further new refused; nothing banned
//! ```
//!
//! The asymmetry is deliberate and §4.6 gives the reason: "Several nodes share one address
//! behind a carrier-grade NAT or in one /64, and a ban would lock all out for what one did."
//! So an address is **never** banned for its budget, while a node ID is — and "only completed
//! handshakes count", so "a forged source address cannot get another node banned".
//!
//! Two further rules live here because they share this arithmetic: the open-connection caps
//! (64 per host address, 256 per site) and the simultaneous-dial tie-break ("keep the one
//! whose client has the lower node ID compared as bytes").

use std::collections::HashMap;

/// §4.6: new connections accepted from one node ID per minute.
pub const NODE_NEW_PER_MIN: u32 = 10;
/// §4.6: how long a node ID is banned for exceeding the row above.
pub const NODE_BAN_SECS: u64 = 24 * 60 * 60;
/// §4.6: new connections accepted from one host address per minute.
pub const ADDR_NEW_PER_MIN: u32 = 30;
/// §4.6: open connections kept with peers at one host address.
pub const MAX_OPEN_PER_ADDR: usize = 64;
/// §4.6: open connections kept with peers in one site.
pub const MAX_OPEN_PER_SITE: usize = 256;
/// The width of the sliding window the rows are counted over.
pub const WINDOW_SECS: u64 = 60;

/// What §4.6 says to do about a completed handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// Accept it.
    Allow,
    /// Close it with `BUSY`; nothing is banned.
    Refuse,
    /// Ban the node ID for [`NODE_BAN_SECS`] and close this connection.
    Ban,
    /// The node ID is already inside a ban; close once the key is known.
    Banned,
}

/// §4.6's two counting rows, the ban list, and the open-connection caps.
#[derive(Debug, Default)]
pub struct Budget {
    /// Completions per node ID per minute (minute index → count).
    by_node: HashMap<[u8; 16], HashMap<u64, u32>>,
    /// Completions per host address per minute.
    by_addr: HashMap<u64, HashMap<u64, u32>>,
    /// Node IDs banned until an instant.
    banned: HashMap<[u8; 16], u64>,
    /// Open connections per host address and per site, counted live.
    open_addr: HashMap<u64, usize>,
    open_site: HashMap<u64, usize>,
}

fn minute(now: u64) -> u64 {
    now / WINDOW_SECS
}

/// Count one completion in a (key → minute → count) map, dropping minutes that have aged out.
fn bump<K: std::hash::Hash + Eq + Copy>(
    map: &mut HashMap<K, HashMap<u64, u32>>,
    key: K,
    now: u64,
) -> u32 {
    let m = minute(now);
    let slots = map.entry(key).or_default();
    // Keep the window to the current and previous minute; older counts cannot matter.
    slots.retain(|&k, _| k + 1 >= m);
    let c = slots.entry(m).or_insert(0);
    *c += 1;
    *c
}

/// How many completions this node ID has in the current minute.
fn count_node(map: &HashMap<[u8; 16], HashMap<u64, u32>>, key: &[u8; 16], now: u64) -> u32 {
    map.get(key)
        .and_then(|s| s.get(&minute(now)))
        .copied()
        .unwrap_or(0)
}

/// How many completions this address has in the current minute.
fn count_addr(map: &HashMap<u64, HashMap<u64, u32>>, key: u64, now: u64) -> u32 {
    map.get(&key)
        .and_then(|s| s.get(&minute(now)))
        .copied()
        .unwrap_or(0)
}

impl Budget {
    /// An empty budget.
    pub fn new() -> Budget {
        Budget::default()
    }

    /// Whether this node ID is inside a ban at `now`.
    pub fn is_banned(&self, node_id: &[u8; 16], now: u64) -> bool {
        self.banned.get(node_id).is_some_and(|until| *until > now)
    }

    /// When a ban ends, if one is recorded. Used by the caller to close open connections of a
    /// banned node ID (§4.6: "Open connections of a banned node ID are closed").
    pub fn banned_until(&self, node_id: &[u8; 16]) -> Option<u64> {
        self.banned.get(node_id).copied()
    }

    /// Record a **completed handshake** and decide its fate.
    ///
    /// `private` marks an address §4.6 exempts "from the host-address row and address bans
    /// where acceptable: in a named network and for a peer found in the local network". The
    /// node-ID row still applies.
    ///
    /// `host_alpn` marks a host ALPN connection (§4.1): it "counts in the host-address row
    /// only, not the node-ID row: a client reconnecting to its user's node is not banned for
    /// it".
    pub fn on_handshake_complete(
        &mut self,
        node_id: [u8; 16],
        addr: u64,
        private: bool,
        host_alpn: bool,
        now: u64,
    ) -> Admission {
        // "During a ban, the node closes a handshake of that node ID once the key is known."
        if self.is_banned(&node_id, now) {
            return Admission::Banned;
        }

        // The node-ID row: 10 per minute, exceeded → banned for 24 h. A host ALPN connection is
        // not counted here.
        if !host_alpn {
            let n = bump(&mut self.by_node, node_id, now);
            if n > NODE_NEW_PER_MIN {
                self.banned
                    .insert(node_id, now.saturating_add(NODE_BAN_SECS));
                return Admission::Ban;
            }
        }

        // The host-address row: 30 per minute, exceeded → refused, nothing banned. A private
        // address is exempt from this row.
        if !private {
            let n = bump(&mut self.by_addr, addr, now);
            if n > ADDR_NEW_PER_MIN {
                return Admission::Refuse;
            }
        }

        Admission::Allow
    }

    /// How many completions a node ID has in the current minute (for assertions and for
    /// `INDEX` nodes that widen the budget themselves).
    pub fn node_count(&self, node_id: &[u8; 16], now: u64) -> u32 {
        count_node(&self.by_node, node_id, now)
    }

    /// How many completions a host address has in the current minute.
    pub fn addr_count(&self, addr: u64, now: u64) -> u32 {
        count_addr(&self.by_addr, addr, now)
    }

    /// Count a connection that is now open (§4.6's "Open connections" row).
    pub fn opened(&mut self, addr: u64, site: u64) {
        *self.open_addr.entry(addr).or_insert(0) += 1;
        *self.open_site.entry(site).or_insert(0) += 1;
    }

    /// Count a connection that closed.
    pub fn closed(&mut self, addr: u64, site: u64) {
        for (map, key) in [(&mut self.open_addr, addr), (&mut self.open_site, site)] {
            if let Some(n) = map.get_mut(&key) {
                *n = n.saturating_sub(1);
            }
        }
    }

    /// Whether another **accepted** connection fits §4.6's open-connection caps.
    ///
    /// "A node keeps ≤ 64 open connections with peers at one host address and ≤ 256 with peers
    /// in one site. A further connection from there is closed with `BUSY` once its handshake
    /// completes. Both directions count, but only accepted ones are closed."
    pub fn open_fits(&self, addr: u64, site: u64) -> bool {
        let a = self.open_addr.get(&addr).copied().unwrap_or(0);
        let s = self.open_site.get(&site).copied().unwrap_or(0);
        a < MAX_OPEN_PER_ADDR && s < MAX_OPEN_PER_SITE
    }
}

/// Which of two simultaneously completed connections §4.6 keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keep {
    /// This node's connection: its own client (opener) had the lower node ID.
    Ours,
    /// The peer's.
    Theirs,
}

/// §4.6's tie-break: "When two nodes dial each other at once in one family, two connections
/// complete. Both keep the one whose client (its opener) has the lower node ID compared as
/// bytes."
///
/// Called by the node that opened the connection in question: `our_id` is its client's node ID,
/// `their_id` the other's.
pub fn keep_simultaneous(our_id: &[u8; 16], their_id: &[u8; 16]) -> Keep {
    if our_id < their_id {
        Keep::Ours
    } else {
        Keep::Theirs
    }
}

/// §4.6: "at most one connection per peer and address family" — a node MUST NOT open a second
/// connection in a family where it already has one with that peer.
pub fn may_open_in_family(existing: usize) -> bool {
    existing == 0
}
