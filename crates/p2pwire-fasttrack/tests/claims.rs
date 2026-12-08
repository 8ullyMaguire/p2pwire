//! What this crate claims about FastTrack, and what proves each claim.
//!
//! FastTrack has **no published specification**. The artefact is MLDonkey's source at
//! <https://github.com/ygrek/mldonkey>: `src/networks/fasttrack/fasttrackProto.ml` (`parse`,
//! `packet_size`, `parse_head`, `get_xinu`) and `fasttrackPandora.ml` (the send path and the
//! `in_xinu` seed).
//!
//! Earlier in this project FastTrack was recorded as **blocked** on the grounds that no public spec
//! and no reachable source existed - `github.com/fasttrack/gift-fasttrack` and `github.com/giFT/giFT`
//! both return 404 and Debian has no `gift-fasttrack` package. MLDonkey is the artefact that
//! unblocks it, and this file records that the block was a search failure, not an absence.
//!
//! No FastTrack node is running here, so nothing is Measured against a live peer.

use p2pwire_core::evidence::{Claim, Evidence, Tier};

#[test]
fn fasttrack_claims_are_backed_by_mldonkeys_source() {
    let claims = vec![
        Claim::new(
            "fasttrack.markers",
            "a packet starts with 'P' (ping, 1 byte), 'R' (pong, 1 byte) or 'K' (a real packet, \
             5 + length bytes)",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "fasttrackProto.ml's `parse`: '0x50 -> DirectPacket, PingReq | 0x52 -> DirectPacket, \
             PongReq | 0x4b -> ...'; `packet_size` returns 'Some 1' for both ping and pong and \
             'Some (size + 5)' for a real packet",
        ))
        .with(Evidence::probe(
            "the_marker_distinguishes_ping_pong_and_a_real_packet; accepting an unknown marker and \
             swapping ping for pong are both caught",
        )),
        Claim::new(
            "fasttrack.header_permutation",
            "the four header bytes are permuted one of three ways by `in_xinu mod 3`, so the same \
             four bytes mean three different (type, length) pairs",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "fasttrackProto.ml `parse_head`: 'let xtype = Int64.to_int (Int64.rem ciphers.in_xinu \
             int64_3) in get_xinu s pos xtype'; `get_xinu`'s three branches assign the four bytes \
             to msg_hi/msg_lo/len_hi/len_lo in the orders xtype 0: lo,hi,hi,lo; 1: hi,hi,lo,lo; \
             2: hi,lo,hi,lo (each field reassembled big-endian)",
        ))
        .with(Evidence::probe(
            "the_three_permutations_are_distinguishable_from_one_header pins all three against one \
             byte set, and each_permutation_reassembles_the_same_two_fields round-trips twelve \
             consecutive packets. Each single-permutation mutation is caught",
        )),
        Claim::new(
            "fasttrack.counter_seed",
            "the counter seeds at 0x51, so the first packet uses permutation 0",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "fasttrackPandora.ml, fasttrackServers.ml and fasttrackProto.ml each initialise \
             'in_xinu = 0x51L'; 0x51 is 81 and 81 mod 3 is 0",
        ))
        .with(Evidence::probe(
            "the_counter_starts_at_0x51_so_the_first_packet_uses_permutation_zero; seeding 0x50 is \
             caught",
        )),
        Claim::new(
            "fasttrack.counter_advance",
            "the counter advances as `in_xinu ^= !(size + msg_type)` in 32 bits, so it really does \
             change the permutation between packets",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "fasttrackProto.ml `parse`: 'ciphers.in_xinu <- Int64.logxor ciphers.in_xinu \
             (Int64.logand (Int64.lognot (Int64.of_int (size + msg_type))) int64_ffffffff)' - the \
             int64_ffffffff mask is what keeps it 32-bit rather than sign-extended",
        ))
        .with(Evidence::probe(
            "the_counter_advances_as_in_xinu_xor_not_size_plus_type, which checks both the value and \
             that 0x51 ^ 0xFFFFFFFF is the 32-bit complement. Advancing without the complement, and \
             ignoring size, are both caught",
        )),
        Claim::new(
            "fasttrack.type_word_flags",
            "the high byte of the type word is a routing flag and the type is the low byte: 0x00 \
             direct (no prefix), 0x80 unicast (13 bytes), 0xc0 broadcast (9 bytes)",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "fasttrackProto.ml `parse`: 'let msg_flags = (msg_type land 0xff00) lsr 8 in let \
             msg_type = msg_type land 0xff'; case 0x80 reads source ip (5), source port (9), dest \
             ip (11), dest port (15), hops (17) then '5 + 13, size - 13'; case 0xc0 reads 5 + 9; \
             case 0 -> '5, size, DirectPacket'",
        ))
        .with(Evidence::probe(
            "the_flag_byte_selects_the_body_prefix_and_is_not_the_message_type drives all three \
             flags and pins the prefix sizes. Taking flags from the low byte, giving a direct \
             packet a prefix, swapping the two prefixes and both off-by-one prefix lengths are \
             caught, as is a flag declaring a prefix longer than its body",
        )),
        Claim::new(
            "fasttrack.blocked_was_a_search_failure",
            "FastTrack is implementable: the earlier 'no public spec and no reachable source' note \
             was wrong about the source",
            Tier::Measured,
        )
        .with(Evidence::probe(
            "This run: `github.com/fasttrack/gift-fasttrack` and `github.com/giFT/giFT` return 404, \
             `sources.debian.org/api/src/gift-fasttrack/` returns {\"error\":404}, and driving \
             Wayback's availability API for openft.sourceforge.net/spec.html returned \
             'archived_snapshots: {}' - but `git clone https://github.com/ygrek/mldonkey` succeeds \
             and carries src/networks/fasttrack/ with 4486 lines of readable protocol code",
        )),
        Claim::new(
            "fasttrack.what_is_not_here",
            "UNVERIFIED, not implemented: the supernode/ordinary-node roles, the query and reply \
             message bodies (the tag-encoded term lists in `get_query`), the compression              negotiation, and the crypt types (enc_type_1/2/20/80). No live FastTrack peer was \
             contacted - the network's original clients are gone and no node is running here.",
            Tier::Unverified,
        ),
    ];

    for c in &claims {
        c.validate()
            .unwrap_or_else(|e| panic!("claim {} violates the evidence rule: {e}", c.id));
    }

    let unverified: Vec<&str> = claims
        .iter()
        .filter(|c| c.tier == Tier::Unverified)
        .map(|c| c.id.as_str())
        .collect();
    assert_eq!(unverified, vec!["fasttrack.what_is_not_here"]);
}
