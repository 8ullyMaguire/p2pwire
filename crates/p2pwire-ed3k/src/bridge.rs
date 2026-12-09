//! §14's coexistence rules: the port, the socket demultiplex, and "use ed3k when you can".
//!
//! §14 is OPTIONAL — it is for a client speaking both eD2K and ed3k — but where a dual client
//! exists these rules are exact, and one of them is already implemented elsewhere:
//!
//! * §14.1's demultiplex is the *same seven bytes* as §4.3's forbidden salt prefix. `obfs.rs`
//!   already carries them as [`obfs::FORBIDDEN_SALT0`], and this module calls it rather than
//!   declaring a second copy — if the two lists ever drifted, a datagram could be read as both
//!   protocols.
//! * §14.2's derived user hash lives in `identity.rs`; this module only uses its consequence, that
//!   the hash is a **hint**: a silent ed3k endpoint must not cost the eD2K source.
//!
//! The rule with teeth is §14.4's: a peer reachable over both MUST be used over ed3k **only**, and
//! that is not merely "prefer" — the client closes an open eD2K connection and refuses the peer's
//! eD2K upload requests for files it shares on ed3k.

use crate::obfs::FORBIDDEN_SALT0;

/// "A dual-protocol client listens for ed3k on the UDP port whose number equals its advertised
/// eD2K TCP port."
pub fn ed3k_udp_port(e2k_tcp_port: u16) -> u16 {
    e2k_tcp_port
}

/// "**Can ed3k share the eMule UDP socket?** Yes, when the user's eD2K UDP port number equals the
/// TCP port; else ed3k has own socket."
pub fn shares_udp_socket(e2k_udp_port: u16, e2k_tcp_port: u16) -> bool {
    e2k_udp_port == e2k_tcp_port
}

/// Whether a datagram's first byte is one of the plaintext eD2K markers, which "an ed3k salt never
/// does (§4.3)".
///
/// The list is §4.3's, by reference: there is one list in the crate and this is a reader of it.
pub fn looks_like_e2k_plaintext(first_byte: u8) -> bool {
    FORBIDDEN_SALT0.contains(&first_byte)
}

/// How many bytes a plaintext eD2K datagram may start with — the seven above.
pub const E2K_MARKERS: usize = FORBIDDEN_SALT0.len();

/// One legacy user hash in how many matches the derived-hash hint by accident: "one legacy hash in
/// 65,536 matches by accident; a false hint costs one unanswered handshake".
pub const HINT_FALSE_POSITIVE: u32 = 65_536;

/// What a client knows about one peer's standing on ed3k.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Ed3kStanding {
    /// An ed3k connection to the peer is up.
    pub connection_up: bool,
    /// The peer holds a queue place at us, or we at it.
    pub queue_place: bool,
    /// The peer holds an upload slot at us.
    pub slot: bool,
}

impl Ed3kStanding {
    /// Whether the peer is "reachable over ed3k" for §14.4's purposes: "while an ed3k connection
    /// to it is up, or it holds a queue place or slot there".
    pub fn reachable(&self) -> bool {
        self.connection_up || self.queue_place || self.slot
    }
}

/// Whether a client may open an eD2K connection to this peer: never while the peer is reachable
/// over ed3k.
pub fn may_open_e2k(standing: Ed3kStanding) -> bool {
    !standing.reachable()
}

/// Whether an open eD2K connection to this peer must be closed: "closes an open one".
pub fn must_close_e2k(standing: Ed3kStanding) -> bool {
    standing.reachable()
}

/// Whether an eD2K upload request for a file shared on ed3k is refused: "refuses its eD2K upload
/// requests for files it shares on ed3k".
///
/// The file matters: a file that is **not** shared on ed3k is still served over eD2K — the spec
/// scopes the refusal to "files it shares on ed3k".
pub fn may_serve_e2k_upload(standing: Ed3kStanding, shared_on_ed3k: bool) -> bool {
    !(shared_on_ed3k && standing.reachable())
}

/// Whether a source survives an ed3k attempt that got no answer.
///
/// §14.2: "a false hint ... MUST fall back to eD2K when ed3k does not answer and MUST NOT drop a
/// source for it" — so the answer is yes, and it takes no argument that could say otherwise. The
/// function exists so a caller has nowhere to write the wrong branch.
pub fn keep_source_after_silent_ed3k() -> bool {
    true
}

/// Whether a peer may be matched by public IP instead of by derived user hash: only "without a
/// derived hash".
pub fn may_match_by_ip(has_derived_hash: bool) -> bool {
    !has_derived_hash
}
