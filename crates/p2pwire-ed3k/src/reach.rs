//! §9.3 `ReachTest`: the message, its forwarding invariants, and the limits that keep one asker
//! from making a node probe the world.
//!
//! ```text
//! message ReachTest {
//!   bytes   target_id = 1;   // set when forwarded: node to probe
//!   bytes   target_ep = 2;   // set when forwarded: endpoint to probe
//!   fixed64 nonce     = 3;   // chosen by the asker; goes into the PROBE as 8 B, big-endian
//!   bool    ok        = 4;   // answer: a prober was asked
//! }
//! ```
//!
//! One trap sits in that comment and is pinned here: the field is `fixed64`, so protobuf puts it
//! on the wire **little-endian**, while the same number goes into the `PROBE` datagram
//! **big-endian**. [`ReachTest::nonce_be`] is the second form; the encoder is the first.
//!
//! The invariants that are cheap to get wrong:
//!
//! * "A request arriving with `target_id` set is never re-forwarded" — a forwarded request stops
//!   at B; otherwise a mesh of A's could bounce one request around forever.
//! * "`target_ep` MUST be the asker's observed endpoint as A sees it, never asker-supplied" — so
//!   the forwarded form is built by A, and the asker's own message carries no endpoint at all.
//! * A asks up to **2** more B's after a decline, waits **3 s** per B, and the asker waits
//!   **10 s** for A — which covers A's 3 waits exactly (`3 × 3 s < 10 s`, with a second to spare).
//! * A `PROBE` counts if it arrives within **5 s** after A's answer, or **10 s** after the request
//!   when no answer comes (B probes before answering).
//! * A non-`open` node becomes `open` only on PROBEs from **two sites** within 60 min.

use crate::messages::{take_len, HelloError};

/// "A first tries up to 2 *(initial)* more" B's after a decline.
pub const REACH_MORE_B: usize = 2;
/// "A waits ≤ 3 s *(initial)* per B".
pub const PER_B_WAIT_MS: u64 = 3_000;
/// "Asker waits 10 s *(initial)* for A (covers A's 3 waits)".
pub const ASKER_WAIT_MS: u64 = 10_000;
/// "counts ... until 5 s *(initial)* after the answer".
pub const PROBE_AFTER_ANSWER_MS: u64 = 5_000;
/// "or 10 s *(initial)* after the request if none comes".
pub const PROBE_AFTER_REQUEST_MS: u64 = 10_000;
/// "only if from a host the asker sent nothing to in the last 60 min *(initial)*".
pub const PROBE_HOST_QUIET_MS: u64 = 60 * 60 * 1000;
/// "A limits these to 1 per asker address per minute *(initial)*".
pub const A_ASKS_PER_ADDR_PER_MIN: usize = 1;
/// "B limits to 2 per `target_ep` address per minute *(initial)*".
pub const B_PROBES_PER_EP_PER_MIN: usize = 2;
/// "only on the `PROBE`s of two tests asked of peers in different sites".
pub const OPEN_SITES: usize = 2;

/// A `ReachTest` message.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReachTest {
    /// Set when forwarded: the node to probe. Empty in an asker's own request.
    pub target_id: Vec<u8>,
    /// Set when forwarded: the endpoint to probe, as A observed it.
    pub target_ep: Vec<u8>,
    /// The asker's nonce.
    pub nonce: u64,
    /// An answer's "a prober was asked".
    pub ok: bool,
}

impl ReachTest {
    /// An asker's request: no target, no endpoint.
    pub fn ask(nonce: u64) -> ReachTest {
        ReachTest {
            nonce,
            ..Default::default()
        }
    }

    /// A's forwarded request. `target_id` is 16 bytes, `target_ep` 6 or 18.
    pub fn forward(target_id: [u8; 16], target_ep: &[u8], nonce: u64) -> ReachTest {
        ReachTest {
            target_id: target_id.to_vec(),
            target_ep: target_ep.to_vec(),
            nonce,
            ok: false,
        }
    }

    /// An answer from A to the asker.
    pub fn answer(nonce: u64, ok: bool) -> ReachTest {
        ReachTest {
            nonce,
            ok,
            ..Default::default()
        }
    }

    /// The nonce as it goes into the `PROBE`: 8 bytes big-endian.
    pub fn nonce_be(&self) -> [u8; 8] {
        self.nonce.to_be_bytes()
    }

    /// Whether this message is the forwarded form. "A request arriving with `target_id` set is
    /// never re-forwarded."
    pub fn is_forwarded(&self) -> bool {
        !self.target_id.is_empty()
    }

    /// Encodes as §9.3's message. `fixed64` is little-endian on this wire.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.target_id.is_empty() {
            put_bytes(1, &self.target_id, &mut out);
        }
        if !self.target_ep.is_empty() {
            put_bytes(2, &self.target_ep, &mut out);
        }
        if self.nonce != 0 {
            put_key((3 << 3) | 1, &mut out);
            out.extend_from_slice(&self.nonce.to_le_bytes());
        }
        if self.ok {
            put_key((4 << 3) | 0, &mut out);
            put_key(1, &mut out);
        }
        out
    }

    /// Decodes §9.3's message, ignoring unknown fields (§16).
    pub fn decode(buf: &[u8]) -> Result<ReachTest, HelloError> {
        let mut m = ReachTest::default();
        let mut at = 0usize;
        while at < buf.len() {
            let (key, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
            at += n;
            let field = key >> 3;
            let wire = key & 7;
            match (field, wire) {
                (1, 2) | (2, 2) => {
                    let (b, n) = take_len(buf, at)?;
                    at += n;
                    if field == 1 {
                        m.target_id = b.to_vec();
                    } else {
                        m.target_ep = b.to_vec();
                    }
                }
                (3, 1) => {
                    let end = at.checked_add(8).ok_or(HelloError::Malformed)?;
                    if buf.len() < end {
                        return Err(HelloError::Malformed);
                    }
                    let mut be = [0u8; 8];
                    be.copy_from_slice(&buf[at..end]);
                    m.nonce = u64::from_le_bytes(be);
                    at = end;
                }
                (4, 0) => {
                    let (v, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
                    at += n;
                    m.ok = v != 0;
                }
                _ => at += crate::messages::skip(buf, at, wire)?,
            }
        }
        Ok(m)
    }
}

/// "A request arriving with `target_id` set is never re-forwarded."
pub fn may_forward(request: &ReachTest) -> bool {
    !request.is_forwarded()
}

/// "A first tries up to 2 *(initial)* more" — `tried` B's already asked and declined.
pub fn may_try_another_b(tried: usize) -> bool {
    tried < REACH_MORE_B
}

/// "A waits ≤ 3 s *(initial)* per B" — the asker's 10 s covers 3 of those waits.
pub fn asker_covers_a() -> bool {
    (REACH_MORE_B as u64 + 1) * PER_B_WAIT_MS <= ASKER_WAIT_MS
}

/// Whether a `PROBE` arriving at `now` still counts: 5 s after A's answer, or 10 s after the
/// request when A never answered.
pub fn probe_counts(now_ms: u64, asked_at_ms: u64, answered_at_ms: Option<u64>) -> bool {
    match answered_at_ms {
        Some(a) => now_ms <= a + PROBE_AFTER_ANSWER_MS,
        None => now_ms <= asked_at_ms + PROBE_AFTER_REQUEST_MS,
    }
}

/// Whether a `PROBE` from this host is evidence at all: "only if from a host the asker sent
/// nothing to in the last 60 min".
pub fn probe_host_counts(quiet_for_ms: u64) -> bool {
    quiet_for_ms >= PROBE_HOST_QUIET_MS
}

/// Whether a non-`open` node may call itself `open` on this many distinct sites' PROBEs.
pub fn reaches_open(sites: usize) -> bool {
    sites >= OPEN_SITES
}

/// A's own limit: 1 per asker address per minute.
pub fn a_may_ask(count_last_minute: usize) -> bool {
    count_last_minute < A_ASKS_PER_ADDR_PER_MIN
}

/// B's limit: 2 per `target_ep` address per minute, "whichever A asks".
pub fn b_may_probe(count_last_minute: usize) -> bool {
    count_last_minute < B_PROBES_PER_EP_PER_MIN
}

/// A varint, as everywhere else in this crate: no length prefix, little-endian groups of seven
/// bits, at most ten bytes.
fn read_varint(buf: &[u8]) -> Result<(u64, usize), HelloError> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for (i, b) in buf.iter().enumerate() {
        if i >= 10 {
            return Err(HelloError::Malformed);
        }
        value |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Ok((value, i + 1));
        }
        shift += 7;
        if shift >= 70 {
            return Err(HelloError::Malformed);
        }
    }
    Err(HelloError::Malformed)
}

fn put_key(v: u64, out: &mut Vec<u8>) {
    let mut v = v;
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn put_bytes(field: u64, value: &[u8], out: &mut Vec<u8>) {
    put_key((field << 3) | 2, out);
    put_key(value.len() as u64, out);
    out.extend_from_slice(value);
}
