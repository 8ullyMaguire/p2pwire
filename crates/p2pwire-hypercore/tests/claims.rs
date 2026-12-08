//! Hypercore's evidence rule.
//!
//! The witness is the real implementation: `hypercore@11` from npm on this host. Its
//! `lib/messages.js` is the wire schema, and `gen.js` in the scratch tree encoded every
//! vector by calling that package's own codecs. The hex strings in
//! `tests/against_hypercore_js.rs` are its output, copied verbatim.
//!
//! This matters more than usual here: `compact-encoding` is a private convention with no
//! RFC, so "what the reference writes" is the only available definition of correct.

use p2pwire_core::{Claim, Evidence, Tier};

#[test]
fn every_claim_of_this_crate_obeys_the_evidence_rule() {
    let claims = [
        Claim::new(
            "hypercore.varint.widths",
            "a uint is 1 byte at or below 0xfc, else 0xfd + LE u16, else 0xfe + LE u32, else 0xff + LE u64",
            Tier::Derived,
        )
        .with(Evidence::probe("compact-encoding's uint codec in index.js: preencode chooses n <= 0xfc ? 1 : n <= 0xffff ? 3 : n <= 0xffffffff ? 5 : 9"))
        .with(Evidence::probe("hypercore@11 via gen.js printed the full ladder: 0 00, 251 fb, 252 fc, 253 fdfd00, 255 fdff00, 256 fd0001, 65535 fdffff, 65536 fe00000100, 4294967295 feffffffff"))
        .with(Evidence::probe("tests/against_hypercore_js.rs::every_varint_boundary_matches_compact_encoding_byte_for_byte"))
        .with(Evidence::probe("mutation: 'varint boundary 0xfc -> 0xfb' and 'varint u16 form little->big' are both CAUGHT")),
        Claim::new(
            "hypercore.varint.canonical",
            "a value written in a wider form than it needs is refused, so accepted bytes are exactly the bytes the reference encoder produces",
            Tier::Derived,
        )
        .with(Evidence::probe("compact-encoding never writes a value in a wider form: its preencode picks the narrowest width, so a wider form cannot be produced by the encoder"))
        .with(Evidence::probe("tests/against_hypercore_js.rs::a_value_written_in_a_wider_form_than_it_needs_is_refused covers a u16 form holding 252 and 0, and a u32 form holding 253"))
        .with(Evidence::probe("mutation: 'noncanonical u16 accepted' and 'noncanonical u32 accepted' are both CAUGHT - the u16 one only after a test was added for it, which is recorded rather than hidden")),
        Claim::new(
            "hypercore.handshake.shape",
            "the handshake is a flags uint plus a 32-byte capability, 33 bytes in total, and bit 1 says the peer serves seeks",
            Tier::Derived,
        )
        .with(Evidence::probe("hypercore's wire.handshake: c.uint for flags, c.fixed32 for the capability"))
        .with(Evidence::probe("gen.js printed 0011...11 and 0122...22, 33 bytes each"))
        .with(Evidence::probe("tests/against_hypercore_js.rs::the_handshake_is_a_flags_varint_and_a_32_byte_capability"))
        .with(Evidence::probe("mutation: 'handshake seeks bit is bit 2' is CAUGHT")),
        Claim::new(
            "hypercore.request.flags",
            "request flag bits are block 1, hash 2, seek 4, upgrade 8, manifest 16, priority 32; manifest is a bare flag and priority is written only when non-zero",
            Tier::Derived,
        )
        .with(Evidence::probe("hypercore's wire.request encode(): flags = (m.block?1:0)|(m.hash?2:0)|(m.seek?4:0)|(m.upgrade?8:0)|(m.manifest?16:0)|(m.priority?32:0)"))
        .with(Evidence::probe("gen.js printed request_block 0101000000 and request_all 3ffd2c010207030901fd000402052804, and 20010009 for priority 9"))
        .with(Evidence::probe("tests/against_hypercore_js.rs::a_request_carrying_every_optional_field_matches_the_reference_bytes asserts 0x3f sets all six bits"))
        .with(Evidence::probe("tests/against_hypercore_js.rs::a_request_with_a_manifest_flag_but_no_payload_is_valid - flag 16 carries no body in a request"))
        .with(Evidence::probe("mutation: 'request priority flag wrong bit' is CAUGHT")),
        Claim::new(
            "hypercore.range.omits_a_length_of_one",
            "a range of length 1 omits the length field entirely and records that in flag bit 2, so the message is shorter than a length-2 range",
            Tier::Derived,
        )
        .with(Evidence::probe("hypercore's wire.range: c.uint.encode(state, (m.drop?1:0) | (m.length===1?2:0)) then the start, and the length only when length !== 1"))
        .with(Evidence::probe("gen.js printed range_one 0209 (two bytes) against range_many 000904 (three bytes)"))
        .with(Evidence::probe("tests/against_hypercore_js.rs::a_range_of_length_one_omits_its_length_and_says_so_in_a_flag"))
        .with(Evidence::probe("tests/against_hypercore_js.rs::a_range_of_length_one_does_not_consume_the_next_messages_byte proves the boundary lands after two bytes with a cancel message following"))
        .with(Evidence::probe("tests/against_hypercore_js.rs::a_range_of_length_zero_is_written_explicitly_not_omitted - only length 1 is special"))
        .with(Evidence::probe("mutation: 'range never omits length', 'range length-flag ignored on read' and 'range zero treated as one' are all CAUGHT")),
        Claim::new(
            "hypercore.want.flags_are_trailing_and_optional",
            "want and unwant write their flags byte only when `any` is true, so its absence means any: false rather than truncation",
            Tier::Derived,
        )
        .with(Evidence::probe("hypercore's wire.want: `const flags = m.any ? 1 : 0; if (flags !== 0) c.uint.encode(state, flags)`"))
        .with(Evidence::probe("the reference decoder: `const flags = state.start < state.end ? c.uint.decode(state) : 0`"))
        .with(Evidence::probe("gen.js printed want 0064 for any:false and want_any 030101 for any:true"))
        .with(Evidence::probe("tests/against_hypercore_js.rs::a_want_whose_flags_byte_is_missing_reads_as_any_false_not_truncation"))
        .with(Evidence::probe("mutation: 'want flags always written' and 'want missing flags = truncation' are both CAUGHT")),
        Claim::new(
            "hypercore.nodata.reason_is_optional",
            "a noData message's reply reason is absent when zero, and a bare request id is a valid noData",
            Tier::Derived,
        )
        .with(Evidence::probe("hypercore's wire.noData: `c.uint.encode(state, m.reason ? 1 : 0); if (m.reason) c.uint.encode(state, m.reason)` with the same optional-read on decode"))
        .with(Evidence::probe("gen.js printed no_data 0500 and no_data_reason 060103"))
        .with(Evidence::probe("tests/against_hypercore_js.rs::a_no_data_with_no_flags_byte_at_all_still_parses"))
        .with(Evidence::probe("mutation: 'nodata missing flags = truncation' is CAUGHT")),
        Claim::new(
            "hypercore.bitfield.length_is_words",
            "a bitfield's length field counts u32 words, not bytes, so two words encode as 0x02 and are followed by eight bytes",
            Tier::Derived,
        )
        .with(Evidence::probe("hypercore's wire.bitfield uses c.uint32array, which writes the array length in elements"))
        .with(Evidence::probe("gen.js printed bitfield 0202ffffffff01000000 for two words: start 2, count 2, then 8 bytes"))
        .with(Evidence::probe("this was a REAL BUG caught by the oracle: the first implementation wrote a byte count (0208...) and the reference vector disagreed"))
        .with(Evidence::probe("tests/against_hypercore_js.rs::a_bitfield_is_a_start_then_a_byte_length_then_little_endian_words asserts the count byte is 2"))
        .with(Evidence::probe("mutation: 'bitfield word count as bytes' and 'bitfield words big-endian' are both CAUGHT")),
        Claim::new(
            "hypercore.sync.flags",
            "sync flag bits are canUpgrade 1, uploading 2, downloading 4, hasManifest 8, allowPush 16, followed by fork then both lengths",
            Tier::Derived,
        )
        .with(Evidence::probe("hypercore's wire.sync encode(), whose flag expression lists exactly those five bits"))
        .with(Evidence::probe("gen.js printed sync 06000a0c and sync_all 1f010000"))
        .with(Evidence::probe("tests/against_hypercore_js.rs::a_sync_reports_both_lengths_and_all_five_flags asserts 0x06 and 0x1f"))
        .with(Evidence::probe("mutation: 'sync flags bit4 shifted' is CAUGHT")),
        Claim::new(
            "hypercore.node.hash_is_fixed_32",
            "a proof node's hash is exactly 32 bytes; a 31-byte tail is truncation, not a short hash",
            Tier::Derived,
        )
        .with(Evidence::probe("hypercore's node codec uses c.fixed32 for the hash"))
        .with(Evidence::probe("tests/against_hypercore_js.rs::a_node_hash_shorter_than_32_bytes_is_refused, with a 32-byte control that must parse"))
        .with(Evidence::probe("mutation: 'node hash lenient 31 bytes' is CAUGHT only after that test was added - the gap is recorded, not glossed")),
        Claim::new(
            "hypercore.extension.message_is_raw",
            "an extension's message is the raw remainder with no length prefix, so two extensions cannot be concatenated without outside framing",
            Tier::Derived,
        )
        .with(Evidence::probe("hypercore's wire.extension uses c.raw for the message, and c.raw is 'the rest of the buffer'"))
        .with(Evidence::probe("gen.js printed extension 0474657374dead: a 4-byte name then two raw bytes"))
        .with(Evidence::probe("tests/against_hypercore_js.rs::an_extension_is_a_name_then_the_raw_remainder"))
        .with(Evidence::probe("mutation: 'extension name not utf8 checked' is CAUGHT")),
        // -- not implemented, named so the module list cannot imply otherwise
        Claim::new(
            "hypercore.manifest_and_oplog",
            "UNVERIFIED, not implemented: the manifest (signers, quorum, prologue, linked blocks, user data), the oplog entry and header, and multi-signature v0/v1 - a Data message's manifest is passed through as opaque bytes",
            Tier::Unverified,
        ),
        Claim::new(
            "hypercore.merkle_verification",
            "UNVERIFIED, not implemented: merkle tree construction and proof verification, blake2b hashing, and the flat-tree indexing that decides which nodes a proof needs",
            Tier::Unverified,
        ),
        Claim::new(
            "hypercore.signing",
            "UNVERIFIED, not implemented: ed25519 signing, capability derivation, namespace checks and the multisig quorum arithmetic",
            Tier::Unverified,
        ),
        Claim::new(
            "hypercore.stream_framing",
            "UNVERIFIED, not implemented: how these messages are framed on the wire. The messages are the payloads; hypercore runs them over a protocol stream whose length prefix is not in this crate",
            Tier::Unverified,
        ),
        Claim::new(
            "hypercore.live",
            "UNVERIFIED: nothing here has been exchanged with a live hypercore peer. The witness is the npm package's encoder run offline on this host",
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
    for must in [
        "hypercore.manifest_and_oplog",
        "hypercore.merkle_verification",
        "hypercore.signing",
        "hypercore.stream_framing",
        "hypercore.live",
    ] {
        assert!(unverified.contains(&must), "{must} must be declared Unverified");
    }
}
