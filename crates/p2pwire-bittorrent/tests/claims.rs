//! The workspace's evidence rule, applied to BitTorrent.
//!
//! BitTorrent has real specifications (BEP 3, BEP 52, BEP 10, BEP 9), which puts it
//! in ed3k's category rather than Fopnu's: the *specification* is the artifact, and
//! the question is whether this code implements the words. So claims cite the BEP,
//! and where a claim is about behaviour a BEP does not spell out (what happens on a
//! duplicate key), it cites the test that pins the choice.
//!
//! The cross-check against `librqbit-bencode` is cited as evidence for exactly what
//! it proves: that the divergences are real, not that this crate is correct.

use p2pwire_core::{Claim, Evidence, Tier};

#[test]
fn every_claim_of_this_crate_obeys_the_evidence_rule() {
    let claims = [
        Claim::new(
            "bittorrent.v2.piece_layer_padding",
            "a short final piece is padded to the full piece width, and the file root is taken \
             over the padded piece layer balanced with the root of an all-zero piece",
            Tier::Measured,
        )
        .with(Evidence::probe(
            "BEP 52 reference generator bep_0052_torrent_creator.py: leaves_required is \
             blocks_per_piece for every piece after the first, and pad_piece_hash is \
             root_hash([bytes(32)] * blocks_per_piece)",
        ))
        .with(Evidence::probe(
            "tests/v2_reference_padding.rs::the_piece_layer_matches_the_reference_generator \
             (4 roots quoted from the script's run over the same bytes)",
        )),
        Claim::new(
            "bittorrent.peer.session_named_torrent",
            "a peer handshake must name the torrent we asked about, and a v2-only torrent \
             must not be offered to a peer that did not set BEP 52's v2 bit",
            Tier::Derived,
        )
        .with(Evidence::probe("BEP 3: the handshake carries a 20-byte info-hash; BEP 52: v2                               torrents set byte 7 bit 0x10"))
        .with(Evidence::probe(
            "src/session.rs::tests::connect_refuses_a_handshake_for_another_torrent",
        ))
        .with(Evidence::probe(
            "src/session.rs::tests::connect_refuses_a_v2_only_torrent_on_a_peer_without_the_v2_bit",
        )),
        Claim::new(
            "bittorrent.bencode.canonical_integers",
            "an integer has no leading zero and no -0; i03e and i-0e are invalid",
            Tier::Derived,
        )
        .with(Evidence::probe("BEP 3: 'the string must not have leading zeros'"))
        .with(Evidence::probe("tests/bencode_rules.rs::a_leading_zero_in_an_integer_is_rejected")),
        Claim::new(
            "bittorrent.bencode.canonical_lengths",
            "a string length has no leading zero; 03:abc is invalid",
            Tier::Derived,
        )
        .with(Evidence::probe("BEP 3 string grammar"))
        .with(Evidence::probe("tests/bencode_rules.rs::a_leading_zero_in_a_length_is_rejected")),
        Claim::new(
            "bittorrent.bencode.sorted_keys",
            "dictionary keys are strictly increasing as raw bytes, compared without case folding",
            Tier::Derived,
        )
        .with(Evidence::probe("BEP 3: 'keys must appear in sorted order'"))
        .with(Evidence::probe("tests/bencode_rules.rs::keys_are_compared_as_raw_bytes_not_as_text")),
        Claim::new(
            "bittorrent.bencode.duplicate_keys",
            "a duplicate key is rejected rather than resolved to one of the two values",
            Tier::Derived,
        )
        .with(Evidence::probe("implied by BEP 3's sorted-order rule; the choice to refuse is this crate's"))
        .with(Evidence::probe("tests/bencode_rules.rs::a_duplicate_key_is_rejected")),
        Claim::new(
            "bittorrent.bencode.truncated_string",
            "a length longer than the remaining input is an error, not a short string",
            Tier::Derived,
        )
        .with(Evidence::probe("BEP 3 string grammar"))
        .with(Evidence::probe("tests/bencode_rules.rs::a_truncated_string_is_rejected_not_silently_short")),
        Claim::new(
            "bittorrent.bencode.depth_bound",
            "nesting deeper than 256 is refused, so a hostile torrent cannot overflow the stack",
            Tier::Measured,
        )
        .with(Evidence::probe("tests/bencode_rules.rs::a_deeply_nested_value_does_not_blow_the_stack (10,000 levels)")),
        Claim::new(
            "bittorrent.strictness.divergence",
            "this crate refuses duplicate keys, unsorted dicts and leading-zero integers that librqbit-bencode accepts",
            Tier::Measured,
        )
        .with(Evidence::probe("tests/oracle_librqbit.rs - 5 divergence tests, each asserting librqbit accepts AND we refuse"))
        .with(Evidence::probe("librqbit-bencode 9.1.0 stores dicts in a HashMap, so ordering is discarded on decode")),
        Claim::new(
            "bittorrent.bencode.encoder_is_canonical",
            "the encoder sorts keys, so a dict built in any order serialises legally",
            Tier::Measured,
        )
        .with(Evidence::probe("tests/bencode_rules.rs::encoding_a_dict_built_backwards_still_produces_sorted_output")),
        Claim::new(
            "bittorrent.metainfo.info_hash_span",
            "the info hash is taken over the ORIGINAL bytes of the info dict, not a re-encoding",
            Tier::Derived,
        )
        .with(Evidence::probe("BEP 3: the info hash is the SHA-1 of the bencoded info value"))
        .with(Evidence::probe("tests/metainfo_and_hashes.rs::the_info_hash_covers_the_info_dict_only")),
        Claim::new(
            "bittorrent.metainfo.dual_hashes",
            "a torrent gets a v1 hash only if it has `pieces`, a v2 hash only if `meta version` is 2, and a v2-only torrent gets no v1 hash",
            Tier::Derived,
        )
        .with(Evidence::probe("BEP 52 sections on hybrid torrents and the v2-only form"))
        .with(Evidence::probe("tests/metainfo_and_hashes.rs: v1-only, v2-only and hybrid tests")),
        Claim::new(
            "bittorrent.metainfo.span_equals_reencode_under_strictness",
            "because the decoder is strict, encode(decode(x)) == x for every accepted x, so the span and a re-encode provably agree",
            Tier::Measured,
        )
        .with(Evidence::probe("tests/roundtrip_identity.rs: 19 hand-picked canonical inputs + a 500-value sweep + 300 generated dicts"))
        .with(Evidence::probe("UNVERIFIED for a non-canonical source, which this decoder refuses to accept")),
        Claim::new(
            "bittorrent.peer_wire.handshake",
            "68 fixed bytes: 19, protocol string, 8 reserved, 20 info hash, 20 peer id; not length-prefixed",
            Tier::Derived,
        )
        .with(Evidence::probe("BEP 3 handshake diagram"))
        .with(Evidence::probe("tests/wire_protocol.rs::the_handshake_fields_sit_at_the_documented_offsets")),
        Claim::new(
            "bittorrent.peer_wire.framing",
            "4-byte big-endian length counting the type byte; length 0 is a keep-alive with no type byte",
            Tier::Derived,
        )
        .with(Evidence::probe("BEP 3 message framing; the keep-alive rule is stated separately"))
        .with(Evidence::probe("tests/wire_protocol.rs::a_keep_alive_does_not_eat_the_next_messages_length")),
        Claim::new(
            "bittorrent.peer_wire.reserved_bits",
            "extension protocol at byte 5 bit 0x10, DHT at byte 7 bit 0x01, fast at byte 7 bit 0x04",
            Tier::Derived,
        )
        .with(Evidence::probe("BEP 10 / BEP 5 / BEP 6 reserved-bit tables"))
        .with(Evidence::probe("tests/wire_protocol.rs::reserved_bits_are_read_from_the_right_places")),
        Claim::new(
            "bittorrent.extension_protocol.m_direction",
            "the handshake's `m` map is keyed by extension NAME and yields the id that peer accepts, and ids are per-connection",
            Tier::Derived,
        )
        .with(Evidence::probe("BEP 10: `m` is a dict of extension name to the id the peer will accept"))
        .with(Evidence::probe("tests/extension_protocol.rs::the_extension_map_maps_name_to_the_peer_assigned_id"))
        .with(Evidence::probe("tests/extension_protocol.rs::the_same_extension_can_have_a_different_id_per_peer")),
        Claim::new(
            "bittorrent.metadata.header_boundary",
            "a ut_metadata Data reply is a bencoded header followed immediately by the piece bytes, so the header length must be reported, not assumed",
            Tier::Derived,
        )
        .with(Evidence::probe("BEP 9: the reply is the bencoded dict followed by the piece data"))
        .with(Evidence::probe("tests/extension_protocol.rs::a_metadata_reply_is_msg_type_one_and_carries_the_piece_after_the_header")),
        Claim::new(
            "bittorrent.metadata.hash_binds_the_torrent",
            "assembled metadata must SHA-1 to the info hash the connection was opened for, or it is a different torrent",
            Tier::Derived,
        )
        .with(Evidence::probe("BEP 9: the metadata is the info dict, so its SHA-1 is the v1 info hash"))
        .with(Evidence::probe("tests/extension_protocol.rs::metadata_that_does_not_match_the_info_hash_is_refused")),
        // -- not implemented yet, stated so the module list cannot imply otherwise
        Claim::new(
            "bittorrent.transfer",
            "UNVERIFIED, not implemented: piece selection, the choke algorithm, and disk I/O",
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
    // Only the pieces that genuinely are not implemented. `metainfo`, `peer_wire` and
    // `extension_protocol` each came off this list when they landed, which is the
    // point: the assertion tracks the crate, it does not memorialise an old shape.
    let must = "bittorrent.transfer";
    assert!(
        unverified.contains(&must),
        "{must} must be declared Unverified while it is unimplemented"
    );
}
