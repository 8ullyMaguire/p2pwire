//! §10.3's "The requester checks the answer".
//!
//! The bullet the spec puts first is the one that makes a routing table a table of dialable
//! peers instead of a list of whatever an answerer felt like sending:
//!
//! > Computes each returned contact's routing ID from its address and node ID (§6.3); drops a
//! > contact not closer to the target than the answerer, and every contact after a family's
//! > 16th. Closer is judged, in `nodes4` and `nodes6` alike, against the answerer's routing ID
//! > in the connection's family ... never one in the other family.
//!
//! Three asymmetries are easy to collapse and each has a fixture:
//!
//! * **Positional, not by distance.** "Every contact after a family's 16th" is about the order
//!   the answerer chose, so the closest contact in a 17-contact answer is the one dropped.
//! * **A 17th is a FAILED ATTEMPT** (one, however many follow) while a not-closer contact "is
//!   only dropped" — a node whose address just changed can return one honestly.
//! * **A family not in `want` is dropped and NOT failed.** So the want filter runs before the
//!   positional count, or a non-wanted family's 17th would fail the answerer.

use crate::addr::{wanted_families, Addr, Family};
use crate::identity::routing_id_for;

/// §10.3: "every contact after a family's 16th".
pub const MAX_PER_FAMILY: usize = 16;

/// One compact node from an answer: 16-byte node ID plus its endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Contact {
    /// The contact's node ID.
    pub node_id: [u8; 16],
    /// Its address.
    pub addr: Addr,
    /// Its port.
    pub port: u16,
}

impl Contact {
    /// Which family this contact belongs to.
    pub fn family(&self) -> Family {
        self.addr.family()
    }
}

/// `Addr` as the `std` type §6.3's routing ID takes.
pub fn as_ip(addr: &Addr) -> std::net::IpAddr {
    match addr {
        Addr::V4(a) => std::net::IpAddr::V4(std::net::Ipv4Addr::from(*a)),
        Addr::V6(a) => std::net::IpAddr::V6(std::net::Ipv6Addr::from(*a)),
    }
}

/// Split a compact-node list (`nodes4`/`nodes6`, already length-checked by the message
/// decoder) into contacts.
pub fn parse_compact(buf: &[u8], family: Family) -> Vec<Contact> {
    let (size, ep_len) = match family {
        Family::V4 => (22usize, 6usize),
        Family::V6 => (34usize, 18usize),
    };
    let mut out = Vec::with_capacity(buf.len() / size);
    for chunk in buf.chunks_exact(size) {
        let mut id = [0u8; 16];
        id.copy_from_slice(&chunk[..16]);
        let ep = &chunk[16..16 + ep_len];
        let addr = match family {
            Family::V4 => Addr::V4([ep[0], ep[1], ep[2], ep[3]]),
            Family::V6 => {
                let mut a = [0u8; 16];
                a.copy_from_slice(&ep[..16]);
                Addr::V6(a)
            }
        };
        let port = u16::from_be_bytes([ep[ep_len - 2], ep[ep_len - 1]]);
        out.push(Contact {
            node_id: id,
            addr,
            port,
        });
    }
    out
}

/// §10.3's closeness test: XOR distance to the target, compared as bytes.
pub fn closer(
    contact_routing_id: &[u8; 16],
    answerer_routing_id: &[u8; 16],
    target: &[u8; 16],
) -> bool {
    let d = |id: &[u8; 16]| -> [u8; 16] {
        let mut x = [0u8; 16];
        for i in 0..16 {
            x[i] = id[i] ^ target[i];
        }
        x
    };
    d(contact_routing_id) < d(answerer_routing_id)
}

/// What the requester keeps, and what it thinks of the answerer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Checked {
    /// Contacts kept, in the answerer's order.
    pub kept: Vec<Contact>,
    /// Contacts dropped because they were not closer to the target than the answerer.
    pub not_closer: usize,
    /// Contacts dropped because their family was not in `want`.
    pub not_wanted: usize,
    /// §10.3: "An answer with a contact after the 16th counts as one failed attempt for the
    /// answerer."
    pub failed: bool,
}

/// §10.3's check.
///
/// `answerer_id` is the answerer's node ID and `answerer_addr` its address **on this
/// connection** — that is what makes the routing ID the one "in the connection's family".
pub fn check_answer(
    answerer_id: &[u8; 16],
    answerer_addr: &Addr,
    want: u32,
    target: &[u8; 16],
    nodes4: &[u8],
    nodes6: &[u8],
) -> Checked {
    // "what the answerer judged by, above; requester computes it from the answerer's address
    // on that connection". The address given IS the connection's, so this is one routing ID
    // for both lists.
    let answerer_rid = routing_id_for(answerer_id, &as_ip(answerer_addr));
    let (want4, want6) = wanted_families(want);

    let mut out = Checked::default();
    for (family, buf, wanted) in [
        // `want = 0` means "no contacts" (§10.3), so nothing is wanted — including a family
        // the answerer volunteered.
        (Family::V4, nodes4, want4),
        (Family::V6, nodes6, want6),
    ] {
        let contacts = parse_compact(buf, family);
        if !wanted {
            // "Contacts of a family not in `want` are dropped; the answer is not failed for
            // them." Dropped BEFORE the positional count, so a 17th here cannot fail anybody.
            out.not_wanted += contacts.len();
            continue;
        }
        for (i, c) in contacts.iter().enumerate() {
            if i >= MAX_PER_FAMILY {
                // "a correct node cannot produce one": the answer counts as one failed
                // attempt, however many contacts follow.
                out.failed = true;
                continue;
            }
            let rid = routing_id_for(&c.node_id, &as_ip(&c.addr));
            if closer(&rid, &answerer_rid, target) {
                out.kept.push(*c);
            } else {
                // "A not-closer contact is only dropped: a node whose address just changed can
                // return one honestly."
                out.not_closer += 1;
            }
        }
    }
    out
}
