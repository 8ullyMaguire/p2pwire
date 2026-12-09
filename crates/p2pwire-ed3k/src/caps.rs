//! §13.1's capability table, §13/§16's dispatch rule, and the `ROUTER` exception.
//!
//! Two tables live in the spec and both were **extracted from it**, not typed: the message
//! types of §5.2 (which of them are optional) and the extension rows of §13.1 (which bit and
//! which message types each extension owns). The extractor found 15 core types, 37 optional
//! ones and the 16 released numbers 48–63 — so a transcription slip in one table has to
//! survive the other's count.
//!
//! The rule that decides behaviour (§13.1, last paragraph):
//!
//! > A node without the capability answers the message types with `Error{UNSUPPORTED}` (§5.2)
//! > and ignores the fields (§16); one exception (§10.3): a `ROUTER` stores, checks and
//! > returns records of every kind in this table ... whether or not it sets the bit. So
//! > version-1 record kinds are 1 to 18.
//!
//! `UNSUPPORTED` and not `MALFORMED` is the whole point: an unknown or unwanted message type is
//! a version question, not a parse failure, so §16's "additive changes use ... new message
//! types (answered with `UNSUPPORTED`)" stays true for forward compatibility.
//!
//! One reading is spelled out rather than guessed: §13.1 gives **two** bits (14 `ANON` and 15
//! `HOP`) for one group of message types (26, 27, 29–34, 39). Without
//! `extensions/hops.md` on disk, this module takes a node to answer them if it sets **either**
//! bit. Which of the two a given hop message needs is UNVERIFIED here.

/// Bit 0: `ROUTER` — "stores Kad records", may be placed in routing tables.
pub const ROUTER: u32 = 1 << 0;
/// Bit 1: `RELAY`.
pub const RELAY: u32 = 1 << 1;
/// Bit 2: `INDEX`.
pub const INDEX: u32 = 1 << 2;
/// Bit 3: `BROWSE`.
pub const BROWSE: u32 = 1 << 3;
/// Bit 4: `CHAT`.
pub const CHAT: u32 = 1 << 4;
/// Bit 5: free ("was `KAD_DGRAM`, discarded, §10.6"). "Senders leave it 0; receivers ignore it".
pub const FREE: u32 = 1 << 5;
/// Bit 6: `ED2K`, informational.
pub const ED2K: u32 = 1 << 6;
/// Bit 7: `PUZZLE`, reserved — "MUST be 0 in version 1".
pub const PUZZLE: u32 = 1 << 7;
/// Bit 8: `LEVELS`, reserved — "MUST be 0 in version 1".
pub const LEVELS: u32 = 1 << 8;
/// Bit 9: `HTTP`.
pub const HTTP: u32 = 1 << 9;
/// Bit 10: `SETS`.
pub const SETS: u32 = 1 << 10;
/// Bit 11: `LIVE`.
pub const LIVE: u32 = 1 << 11;
/// Bit 12: `PUBSUB`.
pub const PUBSUB: u32 = 1 << 12;
/// Bit 13: `LAN`.
pub const LAN: u32 = 1 << 13;
/// Bit 14: `ANON`.
pub const ANON: u32 = 1 << 14;
/// Bit 15: `HOP`.
pub const HOP: u32 = 1 << 15;
/// Bit 16: `CREDIT`.
pub const CREDIT: u32 = 1 << 16;
/// Bit 17: `LINKS`.
pub const LINKS: u32 = 1 << 17;
/// Bit 18: `PAID`.
pub const PAID: u32 = 1 << 18;
/// Bit 19: `ROOM`.
pub const ROOM: u32 = 1 << 19;
/// Bit 20: `NAMES`.
pub const NAMES: u32 = 1 << 20;
/// Bit 21: `MARKET`.
pub const MARKET: u32 = 1 << 21;
/// Bit 22: `GATEWAY`.
pub const GATEWAY: u32 = 1 << 22;
/// Bit 23: `PROXY`.
pub const PROXY: u32 = 1 << 23;
/// Bit 24: `SERVICE`.
pub const SERVICE: u32 = 1 << 24;

/// Every bit version 1 defines (`0..=24`).
pub const CAPS_DEFINED: u32 = SERVICE | (SERVICE - 1);
/// The two bits §13.1 says "MUST be 0 in version 1".
pub const RESERVED_V1: u32 = PUZZLE | LEVELS;

/// §13.1: "Senders leave it 0; receivers ignore it" (bit 5), and "MUST be 0 in version 1" (bits
/// 7 and 8). A sender is therefore not allowed to announce either.
pub fn sender_may_set(bit: u32) -> bool {
    bit.count_ones() == 1 && (bit & FREE == 0) && (bit & RESERVED_V1 == 0)
}

/// §16's ALPN for a change "an old node would misread". Version 1's is [`crate::ALPN`].
pub const ALPN_V2: &[u8] = b"ed3k/2";

/// §13.1's message types that are optional, and the bits that gate them.
///
/// The 16 numbers 48–63 are neither: "free (released, §10.6)", so they are unknown to version 1
/// and answered with `UNSUPPORTED` like any type added later (§16).
pub const OPTIONAL_MESSAGES: &[(u8, &[u32])] = &[
    (14, &[BROWSE]),
    (15, &[BROWSE]),
    (16, &[CHAT]),
    (18, &[CHAT]),
    (19, &[LIVE]),
    (20, &[LIVE]),
    (21, &[LIVE]),
    (22, &[PUBSUB]),
    (23, &[PUBSUB]),
    (24, &[LAN]),
    (25, &[LAN]),
    // §13.1 gives this whole group one row and two bits; see the module note.
    (26, &[ANON, HOP]),
    (27, &[ANON, HOP]),
    (29, &[ANON, HOP]),
    (30, &[ANON, HOP]),
    (31, &[ANON, HOP]),
    (32, &[ANON, HOP]),
    (33, &[ANON, HOP]),
    (34, &[ANON, HOP]),
    (39, &[ANON, HOP]),
    (35, &[CREDIT]),
    (36, &[CREDIT]),
    (37, &[CREDIT]),
    (40, &[PAID]),
    (41, &[PAID]),
    (42, &[ROOM]),
    (43, &[ROOM]),
    (44, &[NAMES]),
    (45, &[NAMES]),
    (46, &[MARKET]),
    (47, &[MARKET]),
    (64, &[GATEWAY]),
    (65, &[GATEWAY]),
    (66, &[ROOM]),
    (67, &[ROOM]),
    (68, &[SERVICE]),
    (69, &[SERVICE]),
];

/// §5.2 leaves 28 unused ("28 unused"), and 48–63 are "free (released, §10.6)". Neither is a
/// message type in version 1, so both are answered `UNSUPPORTED` like any later addition.
pub const UNUSED_V1: &[u8] = &[28];
/// The released range, low end.
pub const FREE_FIRST: u8 = 48;
/// The released range, high end.
pub const FREE_LAST: u8 = 63;

/// §5.2's core message types: everything the table does NOT mark "optional".
pub const CORE_MESSAGES: &[u8] = &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 17, 38];

/// Which bits a peer must hold to answer this message type.
pub fn message_bits(t: u8) -> Option<&'static [u32]> {
    OPTIONAL_MESSAGES
        .iter()
        .find(|(m, _)| *m == t)
        .map(|(_, bits)| *bits)
}

/// What to do with an incoming message type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dispatch {
    /// A core type: always handled.
    Core,
    /// An optional type whose bit the peer set.
    Handled,
    /// "answered with `Error{UNSUPPORTED}` (§5.2)" — also for a type version 1 does not know.
    Unsupported,
}

/// §13.1/§16's dispatch: core types are always handled; an optional type needs one of its bits;
/// anything else — including the released 48–63 — is `UNSUPPORTED`.
pub fn dispatch(t: u8, caps: u32) -> Dispatch {
    if CORE_MESSAGES.contains(&t) {
        return Dispatch::Core;
    }
    match message_bits(t) {
        Some(bits) if bits.iter().any(|b| caps & b != 0) => Dispatch::Handled,
        _ => Dispatch::Unsupported,
    }
}

/// §13.1: "So version-1 record kinds are 1 to 18".
pub const V1_RECORD_KIND_MAX: u32 = 18;

/// Whether a record kind exists in version 1.
pub fn record_kind_in_v1(kind: u32) -> bool {
    (1..=V1_RECORD_KIND_MAX).contains(&kind)
}

/// The bits a record kind needs, from §13.1's "Wire elements" column. An empty slice means the
/// kind is core: no bit is needed.
pub fn kind_bits(kind: u32) -> &'static [u32] {
    match kind {
        1..=3 => &[],
        // "record kinds 4, 5" of file sets; 8 hidden sets and 9 multi-author sets are under the
        // same bit.
        4 | 5 | 8 | 9 => &[SETS],
        6 => &[LIVE],
        // 7 is claimed by two rows: pub/sub ("record kind 7") and rooms ("uses record kind 7").
        7 => &[PUBSUB, ROOM],
        // "record kind 10" of finding a known node: no bit of its own.
        10 => &[],
        11 | 12 => &[ANON, HOP],
        // "record kind 13" of alias: no bit.
        13 => &[],
        14 | 15 => &[NAMES],
        // "record kind 16" of offline messages: no bit.
        16 => &[],
        17 => &[PROXY],
        18 => &[SERVICE],
        _ => &[],
    }
}

/// §13.1's exception: "a `ROUTER` stores, checks and returns records of every kind in this
/// table ... whether or not it sets the bit".
pub fn stores_kind(kind: u32, caps: u32) -> bool {
    if !record_kind_in_v1(kind) {
        return false;
    }
    if caps & ROUTER != 0 {
        return true;
    }
    let bits = kind_bits(kind);
    bits.is_empty() || bits.iter().any(|b| caps & b != 0)
}
