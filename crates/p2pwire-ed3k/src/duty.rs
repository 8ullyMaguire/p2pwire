//! §11's **Kad duty**: what an index node does when it leaves `ROUTER` unset, and what it owes
//! either way.
//!
//! > Index node normally open, often by operator's word (§9.2); MAY leave `ROUTER` unset (§2), and
//! > is then no Kad router:
//! >
//! > * Not in routing tables (§10.2), keeps no table, answers without contacts. Need not dial at
//! >   all: on a connection it accepted every datagram is masked with its own `obf_id` (§4.3), and
//! >   as A of a `ReachTest` it answers `ok = false` (§9.3).
//! > * Stores record kinds of its choice; answers other kinds as a non-responsible node (§10.3), so
//! >   clients fall back to Kad for those.
//! > * It SHOULD still offer the relay service (§9.4), the eD2K server callback. If it does, it
//! >   sets `RELAY` while open and with a free slot.
//! >
//! > An index node setting `ROUTER` has every duty of one, also storing every record kind.
//!
//! The point of the profile is that an index node is *not* a half router: leaving `ROUTER` unset
//! takes it out of routing tables entirely, and the only reason it may still accept connections is
//! that it answers without contacts and never dials. A node that kept a table while advertising no
//! `ROUTER` would be a router nobody can find.
//!
//! The relay line is the one place where the two profiles agree: the relay service is offered
//! either way, and `RELAY` is set on the same condition — open, and a free slot.

use crate::index::{own_bound_refusal, OwnBound};

/// An index node's role in Kad.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KadRole {
    /// `ROUTER` set: every duty of a router, and it stores every record kind.
    Router,
    /// `ROUTER` unset: not in routing tables, keeps no table, answers without contacts, never
    /// dials, and stores only the kinds it chose.
    NotRouter,
}

impl KadRole {
    /// Whether other nodes may list this node in their routing tables (§10.2).
    pub fn in_routing_tables(self) -> bool {
        matches!(self, KadRole::Router)
    }

    /// Whether it keeps a table of its own.
    pub fn keeps_table(self) -> bool {
        matches!(self, KadRole::Router)
    }

    /// Whether answers carry contacts: a non-router "answers without contacts".
    pub fn answers_with_contacts(self) -> bool {
        matches!(self, KadRole::Router)
    }

    /// Whether it may dial at all: a non-router "need not dial at all".
    pub fn may_dial(self) -> bool {
        matches!(self, KadRole::Router)
    }

    /// What it answers as the **A** of a `ReachTest`: a non-router says `ok = false`, because it
    /// will not probe for the asker.
    pub fn reach_test_ok(self) -> bool {
        matches!(self, KadRole::Router)
    }

    /// Whether it stores `kind`: a router stores every kind, a non-router only the ones it chose.
    pub fn stores_kind(self, chosen: bool) -> bool {
        self == KadRole::Router || chosen
    }

    /// Whether it answers a request for `kind` as the responsible node.
    ///
    /// An index node is "`responsible` for **every** target" (§11) — but only for the kinds it
    /// stores. For any other kind it answers as a non-responsible node, "so clients fall back to
    /// Kad for those".
    pub fn answers_responsible(self, chosen: bool) -> bool {
        self.stores_kind(chosen)
    }
}

/// Whether this node may set `RELAY` on its `Hello`: "it sets `RELAY` while open and with a free
/// slot" — and only if it offers the relay service at all.
pub fn may_set_relay(offers_relay: bool, open: bool, free_slot: bool) -> bool {
    offers_relay && open && free_slot
}

/// §11 **Limits over all targets**, with both axes the spec names: records held "per publisher
/// host address and per publisher site ... over all targets and kinds together".
///
/// Each axis is a separate bound because a single publisher can hold many addresses; the count on
/// each is over everything that publisher published, not per target. Either axis being spent
/// refuses the record, and the refusal is `REJECTED` — the node has room.
pub fn publisher_over_bound(host: (usize, usize), site: (usize, usize)) -> Option<OwnBound> {
    let (host_held, host_bound) = host;
    let (site_held, site_bound) = site;
    match (
        own_bound_refusal(host_held, host_bound),
        own_bound_refusal(site_held, site_bound),
    ) {
        (Some(_), _) | (_, Some(_)) => Some(OwnBound::Rejected),
        _ => None,
    }
}
