//! §4.4's size shaping and fragment reassembly.
//!
//! Two halves, both arithmetic:
//!
//! - **Padding.** "Layer adds 13 bytes plus padding: `13 + pad_len + QUIC datagram` MUST NOT
//!   exceed the UDP payload the path carries" — so an unsplit `HANDSHAKE` carrying a 1,200-byte
//!   Initial has `pad_len` of at most **19** while the path MTU is unknown (1,232 − 13 − 1,200).
//! - **Fragments.** A message's pieces "joined in `idx` order, are one QUIC datagram". The drop
//!   rules are the interesting part: `total` below 2, `idx` not below `total`, a later piece
//!   with another `total`, a second piece with one `idx` — and the resource limits that keep a
//!   stranger from filling the four places per source address with forged pieces. That person
//!   *can* fill them (§4.4 says so), which is why a sender escalates to unsplit.

/// The layer's fixed cost per datagram (§4.4: "Layer adds 13 bytes plus padding").
pub const LAYER_OVERHEAD: usize = 13;

/// The IPv6 minimum MTU's UDP payload: 1,232 bytes (§4.4).
pub const IPV6_MIN_UDP_PAYLOAD: usize = 1232;

/// A QUIC Initial's size (§4.4).
pub const QUIC_INITIAL: usize = 1200;

/// The path payload the binding needs (§4.4: "Binding needs a path carrying 1,213 bytes").
pub const PATH_MIN: usize = 1213;

/// §4.4: the most `pad_len` an unsplit Initial may use while the path MTU is unknown.
pub const MAX_PAD_UNKNOWN_MTU: usize = 19;

/// §4.4: "Receiver keeps ≤ 4 incomplete messages per source address and port".
pub const MAX_INCOMPLETE_PER_ENDPOINT: usize = 4;

/// §4.4: "drops one after 3 s".
pub const INCOMPLETE_TIMEOUT_SECS: u64 = 3;

/// §4.4: "A message whose pieces total more than 1,500 bytes is dropped".
pub const MAX_MESSAGE_BYTES: usize = 1500;

/// §4.4: "All incomplete messages together hold ≤ 4 MiB".
pub const MAX_INCOMPLETE_BYTES: usize = 4 * 1024 * 1024;

/// §4.4: "and number ≤ 65,536".
pub const MAX_INCOMPLETE_MESSAGES: usize = 65_536;

/// §4.4: "3rd flight of a type and all later go unsplit" — so the 3rd and beyond.
pub const UNSPLIT_FROM_FLIGHT: u8 = 3;

/// §4.4: `DATA` datagrams carry `pad_len = 0` once the packet exceeds 256 bytes.
pub const DATA_PAD_THRESHOLD: usize = 256;

/// §4.4: "3 such probes lost → close with `CLOSED`".
pub const MAX_LOST_PATH_PROBES: u32 = 3;

/// §4.4: "Until the peer's address is validated, bytes ... MUST NOT exceed 3× the bytes that
/// arrived from it on the wire".
pub const AMPLIFICATION_LIMIT: u64 = 3;

/// The most `pad_len` a datagram may use, or `None` when it cannot fit the path at all.
///
/// §4.4: `13 + pad_len + QUIC datagram` MUST NOT exceed the UDP payload the path carries.
pub fn pad_limit(path_payload: usize, quic_datagram: usize) -> Option<usize> {
    path_payload.checked_sub(LAYER_OVERHEAD + quic_datagram)
}

/// Whether a `DATA` datagram must carry no padding (§4.4's two rules for it).
///
/// "`DATA` datagrams SHOULD carry `pad_len = 0` once the packet exceeds 256 bytes; smaller ones
/// SHOULD be padded randomly. A `DATA` datagram whose QUIC datagram is at maximum size MUST
/// carry `pad_len = 0`."
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataPad {
    /// `pad_len` MUST be 0.
    Zero,
    /// `pad_len` SHOULD be random.
    Random,
}

/// §4.4's `DATA` padding policy.
pub fn data_pad_policy(quic_datagram: usize, at_max_size: bool) -> DataPad {
    if at_max_size || quic_datagram > DATA_PAD_THRESHOLD {
        DataPad::Zero
    } else {
        DataPad::Random
    }
}

/// §4.4's fragmentation escalation: "3rd flight of a type and all later go unsplit".
pub fn send_unsplit(flight: u8) -> bool {
    flight >= UNSPLIT_FROM_FLIGHT
}

/// §4.4's anti-amplification budget: bytes sent so far against bytes received.
pub fn may_send(received: u64, sent: u64, wanted: u64) -> bool {
    sent.saturating_add(wanted) <= received.saturating_mul(AMPLIFICATION_LIMIT)
}

/// Why a piece was dropped (§4.4's bullet list, plus the resource limits).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dropped {
    /// `total` is below 2: a one-piece "fragment" is not a fragment.
    TotalTooSmall,
    /// `idx` is not below `total`.
    IndexOutOfRange,
    /// A later piece of this message carried another `total`; the first arriving piece fixed it.
    TotalChanged,
    /// A second piece with one `idx`; the first counts.
    DuplicateIndex,
    /// The pieces of this message total more than 1,500 bytes.
    MessageTooLarge,
    /// The message never completed and timed out.
    TimedOut,
}

/// The outcome of offering a piece to the reassembler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Accepted {
    /// Stored; the message is not yet complete.
    Piece,
    /// Complete: the datagram, pieces joined in `idx` order.
    Complete(Vec<u8>),
    /// Refused.
    Dropped(Dropped),
}

/// A message being reassembled.
#[derive(Debug, Clone)]
struct Partial {
    total: usize,
    pieces: Vec<Option<Vec<u8>>>,
    bytes: usize,
    started: u64,
    endpoint: (u32, u16),
}

impl Partial {
    fn complete(&self) -> bool {
        self.pieces.iter().all(|p| p.is_some())
    }

    fn join(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.bytes);
        for p in &self.pieces {
            if let Some(b) = p {
                out.extend_from_slice(b);
            }
        }
        out
    }
}

/// §4.4's fragment reassembler: messages kept per (source address and port, `msg_id`), with the
/// timeout and the three resource limits.
#[derive(Debug, Default)]
pub struct Reassembler {
    partial: Vec<(u64, Partial)>,
    total_bytes: usize,
}

impl Reassembler {
    /// An empty reassembler.
    pub fn new() -> Reassembler {
        Reassembler::default()
    }

    /// How many incomplete messages are held.
    pub fn len(&self) -> usize {
        self.partial.len()
    }

    /// Whether it holds none.
    pub fn is_empty(&self) -> bool {
        self.partial.is_empty()
    }

    /// The bytes the incomplete messages hold together.
    pub fn bytes(&self) -> usize {
        self.total_bytes
    }

    /// Incomplete messages held for one endpoint.
    pub fn held_for(&self, endpoint: (u32, u16)) -> usize {
        self.partial
            .iter()
            .filter(|(_, p)| p.endpoint == endpoint)
            .count()
    }

    /// Drop every message older than the 3 s timeout (§4.4: "drops one after 3 s").
    pub fn purge(&mut self, now: u64) {
        let stale: Vec<u64> = self
            .partial
            .iter()
            .filter(|(_, p)| now.saturating_sub(p.started) >= INCOMPLETE_TIMEOUT_SECS)
            .map(|(id, _)| *id)
            .collect();
        for id in stale {
            self.remove(id);
        }
    }

    fn remove(&mut self, msg_id: u64) {
        if let Some(i) = self.partial.iter().position(|(id, _)| *id == msg_id) {
            let (_, p) = self.partial.remove(i);
            self.total_bytes = self.total_bytes.saturating_sub(p.bytes);
        }
    }

    /// Offer one piece.
    ///
    /// `total` is the sender's piece count, `idx` this piece's index. The first arriving piece
    /// of a message fixes `total`; any later piece with another `total` is dropped.
    pub fn accept(
        &mut self,
        endpoint: (u32, u16),
        msg_id: u64,
        total: usize,
        idx: usize,
        payload: Vec<u8>,
        now: u64,
    ) -> Accepted {
        self.purge(now);

        // "Dropped: `FRAGMENT` with `total` below 2, or `idx` not below `total`."
        if total < 2 {
            return Accepted::Dropped(Dropped::TotalTooSmall);
        }
        if idx >= total {
            return Accepted::Dropped(Dropped::IndexOutOfRange);
        }

        // An existing message: the first piece fixed its `total`.
        if let Some((_, p)) = self.partial.iter_mut().find(|(id, _)| *id == msg_id) {
            if p.total != total {
                return Accepted::Dropped(Dropped::TotalChanged);
            }
            // "Of two pieces with one `idx` the first counts."
            if p.pieces[idx].is_some() {
                return Accepted::Dropped(Dropped::DuplicateIndex);
            }
            p.bytes += payload.len();
            if p.bytes > MAX_MESSAGE_BYTES {
                self.remove(msg_id);
                return Accepted::Dropped(Dropped::MessageTooLarge);
            }
            let added = payload.len();
            p.pieces[idx] = Some(payload);
            self.total_bytes += added;
            if p.complete() {
                let joined = p.join();
                self.remove(msg_id);
                return Accepted::Complete(joined);
            }
            return Accepted::Piece;
        }

        // A new message. Its own size must be within the cap.
        if payload.len() > MAX_MESSAGE_BYTES {
            return Accepted::Dropped(Dropped::MessageTooLarge);
        }

        // Resource limits, before the new message is admitted.
        //
        // "Receiver keeps ≤ 4 incomplete messages per source address and port ... when a fifth
        // starts, oldest dropped."
        while self.held_for(endpoint) >= MAX_INCOMPLETE_PER_ENDPOINT {
            let oldest = self
                .partial
                .iter()
                .filter(|(_, p)| p.endpoint == endpoint)
                .min_by_key(|(id, _)| *id)
                .map(|(id, _)| *id);
            match oldest {
                Some(id) => self.remove(id),
                None => break,
            }
        }
        // "All incomplete messages together hold ≤ 4 MiB and number ≤ 65,536; beyond either,
        // oldest dropped."
        while self.total_bytes + payload.len() > MAX_INCOMPLETE_BYTES
            || self.partial.len() >= MAX_INCOMPLETE_MESSAGES
        {
            let oldest = self
                .partial
                .iter()
                .min_by_key(|(id, _)| *id)
                .map(|(id, _)| *id);
            match oldest {
                Some(id) => self.remove(id),
                None => break,
            }
        }

        let mut pieces = vec![None; total];
        pieces[idx] = Some(payload);
        let bytes = pieces[idx].as_ref().map(|p| p.len()).unwrap_or(0);
        self.total_bytes += bytes;
        let p = Partial {
            total,
            pieces,
            bytes,
            started: now,
            endpoint,
        };
        if p.complete() {
            // `total` cannot be 1 here (refused above), so this is unreachable in practice; it
            // keeps the invariant explicit if the rule ever changes.
            let joined = p.join();
            return Accepted::Complete(joined);
        }
        self.partial.push((msg_id, p));
        Accepted::Piece
    }
}
