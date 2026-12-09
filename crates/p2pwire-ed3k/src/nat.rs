//! §9: address classification, relay listing, and the two traversal messages.
//!
//! Three pieces of §9 that are arithmetic rather than parsing, and are the ones a peer gets
//! wrong silently:
//!
//! - **§9.2's class table**, tried top-down, whose `cone`/`symmetric` split rests on "the
//!   lead": `≥ 3` counted reports naming one endpoint and **at least twice as many as any
//!   other** ([`lead_endpoint`]). The factor of two is the whole defence against two lying
//!   sites moving a node's address.
//! - **§9.4's listing table**, which is not symmetric between families, and its ordering:
//!   "those with endpoints in both families first and, among equals, the ones it chose last".
//! - **§9.5's `seen`**, which a relay sets to the family the `Punch` arrived on — so `seen`
//!   is only ever `1`, `2` or `0`, and "a forwarded `Punch` whose `seen` is not 1 or 2 is
//!   `Error{MALFORMED}`, wherever it arrives". `3` is exactly the value that does not exist.

use crate::frame::read_varint;
use crate::messages::{put_key, put_raw, skip, take_len, HelloError};

/// §9.2's four classes, with the numbers `Hello.nat` and `Punch.nat` carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NatClass {
    /// 0: too few reports, or reports naming different addresses.
    #[default]
    Unknown,
    /// 1: `PROBE`s of two `ReachTest`s from peers in different sites arrived within 60 min, or
    /// unasked connections arrived, or the operator declared the node open.
    Open,
    /// 2: one endpoint has the lead; no evidence for `open`.
    Cone,
    /// 3: one address has the lead; no endpoint has it.
    Symmetric,
}

impl NatClass {
    /// The wire value (§9.2's table's parenthesised numbers).
    pub fn to_u32(self) -> u32 {
        match self {
            NatClass::Unknown => 0,
            NatClass::Open => 1,
            NatClass::Cone => 2,
            NatClass::Symmetric => 3,
        }
    }

    /// Read a class; anything else is `unknown` (§5.5: `nat` "0 when unknown").
    pub fn from_u32(n: u32) -> NatClass {
        match n {
            1 => NatClass::Open,
            2 => NatClass::Cone,
            3 => NatClass::Symmetric,
            _ => NatClass::Unknown,
        }
    }
}

/// One counted report (§9.2): what a peer said our endpoint was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    /// The address named, 4 bytes for IPv4 in the first four and 12 zeros after.
    pub addr: [u8; 16],
    /// The port named.
    pub port: u16,
    /// The reporting peer's site: /24 or /48 (§9.2), a host address in a named network.
    pub site: u64,
}

impl Report {
    /// The endpoint a report names: address and port.
    pub fn endpoint(&self) -> ([u8; 16], u16) {
        (self.addr, self.port)
    }
}

/// §9.2's "the lead": `≥ 3` counted reports name one endpoint and at least **twice as many as
/// any other**.
///
/// The comparison is strict: two reports for the leader against one for another endpoint is
/// exactly twice, which does not clear the bar (`at least twice as many` requires `2 × 1 = 2`,
/// which `2 >= 2` does satisfy — but three such readings must not let one peer move the
/// address, so the factor is asserted from both sides in the tests).
pub fn lead_endpoint(reports: &[Report]) -> Option<([u8; 16], u16)> {
    let mut counts: Vec<(([u8; 16], u16), usize)> = Vec::new();
    for r in reports {
        let ep = r.endpoint();
        match counts.iter_mut().find(|(e, _)| *e == ep) {
            Some((_, c)) => *c += 1,
            None => counts.push((ep, 1)),
        }
    }
    best(counts, 3)
}

/// §9.2's "Address has the lead by the same rule, counting reports naming it whatever their
/// port."
pub fn lead_address(reports: &[Report]) -> Option<[u8; 16]> {
    let mut counts: Vec<([u8; 16], usize)> = Vec::new();
    for r in reports {
        match counts.iter_mut().find(|(a, _)| *a == r.addr) {
            Some((_, c)) => *c += 1,
            None => counts.push((r.addr, 1)),
        }
    }
    best(counts, 3)
}

/// The shared arithmetic: a leader with at least `min` reports and twice as many as any other.
fn best<T: PartialEq + Copy>(counts: Vec<(T, usize)>, min: usize) -> Option<T> {
    let (top, top_n) = counts.iter().copied().max_by_key(|(_, n)| *n)?;
    if top_n < min {
        return None;
    }
    let second = counts
        .iter()
        .filter(|(v, _)| *v != top)
        .map(|(_, n)| *n)
        .max()
        .unwrap_or(0);
    if top_n >= 2 * second {
        Some(top)
    } else {
        None
    }
}

/// What §9.2 accepts as evidence for `open`, besides the lead rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OpenEvidence {
    /// `PROBE`s of two `ReachTest`s asked of peers in different sites arrived within 60 min.
    pub reach_tests_in_two_sites: bool,
    /// Unasked connections arrived.
    pub unasked_connections: bool,
    /// The operator declared the node open in this family.
    pub operator_declared: bool,
}

impl OpenEvidence {
    fn any(&self) -> bool {
        self.reach_tests_in_two_sites || self.unasked_connections || self.operator_declared
    }
}

/// §9.2's class table, **tried top-down, first fit wins**.
pub fn classify(reports: &[Report], evidence: OpenEvidence) -> NatClass {
    // `open` (1)
    if evidence.any() {
        return NatClass::Open;
    }
    // `cone` (2): one endpoint has the lead.
    if lead_endpoint(reports).is_some() {
        return NatClass::Cone;
    }
    // `symmetric` (3): one address has the lead; no endpoint has it.
    if lead_address(reports).is_some() {
        return NatClass::Symmetric;
    }
    // `unknown` (0): else.
    NatClass::Unknown
}

/// §9.4's `Relay`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Relay {
    /// Request: true = hold a slot, false = release.
    pub reserve: bool,
    /// Answer: seconds the slot is held without traffic.
    pub ttl: u32,
}

impl Relay {
    /// Parse a `Relay`; field 3 belongs to the anonymous-path extension and is skipped.
    pub fn decode(buf: &[u8]) -> Result<Relay, HelloError> {
        let mut r = Relay::default();
        let mut at = 0usize;
        while at < buf.len() {
            let (key, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
            at += n;
            let field = key >> 3;
            let wire = key & 7;
            match (field, wire) {
                (1, 0) | (2, 0) => {
                    let (v, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
                    at += n;
                    if field == 1 {
                        r.reserve = v != 0;
                    } else {
                        r.ttl = v as u32;
                    }
                }
                _ => at += skip(buf, at, wire)?,
            }
        }
        Ok(r)
    }

    /// Serialise a `Relay`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.reserve {
            put_varint(1, 1, &mut out);
        }
        if self.ttl != 0 {
            put_varint(2, u64::from(self.ttl), &mut out);
        }
        out
    }
}

/// §9.4's release answer: "`Relay{reserve = false}` returns the slot, answered `Relay{ttl = 0}`".
///
/// Expressed as a function so the zero is not a special case at each call site.
pub fn release_answer() -> Relay {
    Relay {
        reserve: false,
        ttl: 0,
    }
}

/// A relay as a node holds it, for §9.4's listing: which families it has an endpoint in, and
/// when it was chosen (for the "chose last" tie-break).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayRef {
    /// The relay's node ID or an index — opaque here.
    pub id: u32,
    /// It has an endpoint in IPv4.
    pub has4: bool,
    /// It has an endpoint in IPv6.
    pub has6: bool,
    /// Order chosen; higher = chosen later.
    pub chosen: u64,
}

/// §9.4's listing table:
///
/// ```text
/// The node is not open in | relays4    | relays6
/// IPv4 only / no IPv6     | both relays| none
/// IPv6 only / no IPv4     | none       | both relays
/// both families           | both relays| one of them
/// ```
///
/// A list holds "relays with an endpoint in the list's family, those with endpoints in both
/// families first and, among equals, the ones it chose last", at most 2 in `relays4` and 1 in
/// `relays6` when both families are closed. A node open in a family lists nothing there.
pub fn relay_lists(
    open4: bool,
    has4: bool,
    open6: bool,
    has6: bool,
    relays: &[RelayRef],
) -> (Vec<u32>, Vec<u32>) {
    // Which lists the node fills. Each row of the table is a statement about the families the
    // node HAS, not about where it is open: a node with an IPv4 endpoint lists its relays in
    // `relays4` (that is how an initiator learns its observed IPv4 endpoint), whatever its
    // class. A node open in both families holds no reservation at all (§9.4's first
    // sentence), so it lists nothing.
    let needs_any = !(open4 && open6);
    let want4 = needs_any && has4;
    let want6 = needs_any && has6;
    // Row 3, "both families": relays4 takes both relays, relays6 one of them.
    let both_closed = !open4 && !open6 && has4 && has6;

    let list = |family4: bool, cap: usize| -> Vec<u32> {
        let mut candidates: Vec<RelayRef> = relays
            .iter()
            .copied()
            .filter(|r| if family4 { r.has4 } else { r.has6 })
            .collect();
        // Both-family relays first, then chosen last.
        candidates.sort_by(|a, b| {
            let ab = a.has4 && a.has6;
            let bb = b.has4 && b.has6;
            bb.cmp(&ab).then(b.chosen.cmp(&a.chosen))
        });
        candidates.into_iter().take(cap).map(|r| r.id).collect()
    };

    let r4 = if want4 { list(true, 2) } else { Vec::new() };
    let r6_cap = if both_closed { 1 } else { 2 };
    let r6 = if want6 {
        list(false, r6_cap)
    } else {
        Vec::new()
    };
    (r4, r6)
}

/// §9.5's `Punch`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Punch {
    /// To the relay: the target. To the target: the initiator.
    pub peer_id: Vec<u8>,
    /// Sender's IPv4 endpoints; the relay replaces the family it received on.
    pub ep4: Option<Vec<u8>>,
    /// See [`Punch::ep4`].
    pub ep6: Option<Vec<u8>>,
    /// Sender's class in the family of its own hop to the relay.
    pub nat: u32,
    /// Chosen by the initiator, random, forwarded unchanged; 0 in the target's answer.
    pub nonce: u64,
    /// Set by the relay only: bit 0 = `ep4`, bit 1 = `ep6` is the observed endpoint.
    pub seen: u32,
}

impl Punch {
    /// Parse a `Punch`.
    pub fn decode(buf: &[u8]) -> Result<Punch, HelloError> {
        let mut p = Punch::default();
        let mut at = 0usize;
        while at < buf.len() {
            let (key, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
            at += n;
            let field = key >> 3;
            let wire = key & 7;
            match (field, wire) {
                (1, 2) | (2, 2) | (3, 2) => {
                    let (b, n) = take_len(buf, at)?;
                    at += n;
                    match field {
                        1 => p.peer_id = b.to_vec(),
                        2 => p.ep4 = Some(b.to_vec()),
                        _ => p.ep6 = Some(b.to_vec()),
                    }
                }
                (4, 0) | (6, 0) => {
                    let (v, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
                    at += n;
                    if field == 4 {
                        p.nat = v as u32;
                    } else {
                        p.seen = v as u32;
                    }
                }
                // Field 5 is `fixed64`, wire type 1: exactly eight bytes, little-endian on the
                // wire, and §9.5 says the target copies it into each PROBE "as 8 B, big-endian".
                (5, 1) => {
                    if at + 8 > buf.len() {
                        return Err(HelloError::Malformed);
                    }
                    let mut b = [0u8; 8];
                    b.copy_from_slice(&buf[at..at + 8]);
                    at += 8;
                    p.nonce = u64::from_le_bytes(b);
                }
                _ => at += skip(buf, at, wire)?,
            }
        }
        Ok(p)
    }

    /// Serialise a `Punch`, writing `nonce` as the `fixed64` §9.5 requires.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.peer_id.is_empty() {
            put_bytes(1, &self.peer_id, &mut out);
        }
        if let Some(b) = &self.ep4 {
            put_bytes(2, b, &mut out);
        }
        if let Some(b) = &self.ep6 {
            put_bytes(3, b, &mut out);
        }
        if self.nat != 0 {
            put_varint(4, u64::from(self.nat), &mut out);
        }
        if self.nonce != 0 {
            put_key((5 << 3) | 1, &mut out);
            out.extend_from_slice(&self.nonce.to_le_bytes());
        }
        if self.seen != 0 {
            put_varint(6, u64::from(self.seen), &mut out);
        }
        out
    }

    /// The bytes a `PROBE` carries: `nonce` as 8 bytes **big-endian** (§9.5).
    pub fn probe_nonce(&self) -> [u8; 8] {
        self.nonce.to_be_bytes()
    }

    /// §9.5's **Who may ask**, the structural half: "a forwarded `Punch` (`seen` not 0) whose
    /// `seen` is not 1 or 2 is `Error{MALFORMED}`, wherever it arrives".
    ///
    /// `seen` is a single bit — the family the relay received the `Punch` on — so 3 never
    /// exists, and > 3 is as invalid as 3.
    pub fn check_seen(&self) -> Result<(), HelloError> {
        match self.seen {
            0 | 1 | 2 => Ok(()),
            _ => Err(HelloError::Malformed),
        }
    }

    /// Whether this is a request to the node as relay (`seen` 0) or a forwarded punch.
    pub fn is_request(&self) -> bool {
        self.seen == 0
    }
}

/// §9.4: a node keeps reservations at **≥ 2** relays while it has an address in a family where
/// it is not `open`.
pub const MIN_RELAYS: usize = 2;

/// §9.4's per-list cap: "List ≤ 2 relays (§10.3)".
pub const MAX_RELAYS_PER_LIST: usize = 2;

/// §9.5: at most 50 `PROBE`s per punch (initial).
pub const MAX_PROBES_PER_PUNCH: usize = 50;

/// §9.5: "≤ 3 to an endpoint `seen` does not mark" — a claim, and a false one would aim probes
/// at a third party.
pub const MAX_PROBES_TO_CLAIMED: usize = 3;

fn put_varint(field: u64, value: u64, out: &mut Vec<u8>) {
    put_key((field << 3) | 0, out);
    put_raw(value, out);
}

fn put_bytes(field: u64, value: &[u8], out: &mut Vec<u8>) {
    put_key((field << 3) | 2, out);
    put_raw(value.len() as u64, out);
    out.extend_from_slice(value);
}
