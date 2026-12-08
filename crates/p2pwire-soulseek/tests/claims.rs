//! Soulseek's evidence rule.
//!
//! The protocol has no normative document: Nicotine+'s `doc/SLSKPROTOCOL.md` is the
//! community's reference, written from observation. So the evidence is of two kinds —
//! that document, and bytes produced by an independent implementation (CPython's zlib,
//! and the spec's own worked login example). Anything this crate does not implement is
//! named UNVERIFIED so the module list cannot be read as a complete client.

use p2pwire_core::{Claim, Evidence, Tier};

#[test]
fn every_claim_of_this_crate_obeys_the_evidence_rule() {
    let claims = [
        Claim::new(
            "soulseek.framing.length_excludes_itself",
            "the frame length counts the code plus payload but not the 4-byte length field",
            Tier::Measured,
        )
        .with(Evidence::probe("SLSKPROTOCOL.md Server Message Format, and its worked login: length 72 = 4-byte code + 68 payload"))
        .with(Evidence::probe("tests/codec.rs::the_specs_login_byte_stream_parses")),
        Claim::new(
            "soulseek.framing.peer_init_one_byte_code",
            "peer-init frames use a 1-byte code while server and peer frames use 4, so the same bytes parse differently",
            Tier::Measured,
        )
        .with(Evidence::probe("SLSKPROTOCOL.md Peer Init Message Format: `uint32 | uint8`"))
        .with(Evidence::probe("tests/codec.rs::the_same_bytes_parse_differently_under_the_two_framings")),
        Claim::new(
            "soulseek.login.checksum_is_hex_text",
            "the login checksum is the lowercase hex STRING of MD5(username+password), length-prefixed as 32 bytes, not the 16 raw digest bytes",
            Tier::Measured,
        )
        .with(Evidence::probe("SLSKPROTOCOL.md Sending Login Example: `20 00 00 00` then the 32 ASCII hex chars"))
        .with(Evidence::probe("tests/codec.rs::re_encoding_the_specs_login_reproduces_it_byte_for_byte")),
        Claim::new(
            "soulseek.login.md5",
            "MD5 per RFC 1321",
            Tier::Measured,
        )
        .with(Evidence::probe("RFC 1321 test suite, all seven vectors, in tests/codec.rs::md5_matches_the_rfc_1321_test_suite"))
        .with(Evidence::probe("the spec's own checksum d51c9a7e9353746a6020f9602d452929 reproduced from username+password")),
        Claim::new(
            "soulseek.string.empty_is_four_bytes",
            "a string is a uint32 length then bytes, so an empty string is still 4 bytes on the wire",
            Tier::Derived,
        )
        .with(Evidence::probe("SLSKPROTOCOL.md Packing / String"))
        .with(Evidence::probe("tests/codec.rs::an_empty_string_is_four_bytes_not_zero")),
        Claim::new(
            "soulseek.search.compression_flag",
            "a FileSearchResponse payload starts with 1 for zlib-compressed or 0 for plain, and the flag is required",
            Tier::Derived,
        )
        .with(Evidence::probe("SLSKPROTOCOL.md Peer Code 9: Send step 11 and Receive step 1"))
        .with(Evidence::probe("tests/codec.rs::the_compression_flag_zero_means_plain_bytes"))
        .with(Evidence::probe("tests/codec.rs::a_flag_other_than_zero_or_one_is_refused")),
        Claim::new(
            "soulseek.search.optional_tail",
            "the obsolete `unknown` field and the private-results count are optional, so they are detected by the bytes remaining rather than assumed",
            Tier::Derived,
        )
        .with(Evidence::probe("SLSKPROTOCOL.md Peer Code 9 Receive steps 9-10: 'Optional (not sent by older Nicotine+ versions)' and 'Optional (not sent by Soulseek NS)'"))
        .with(Evidence::probe("tests/codec.rs::the_optional_trailing_fields_may_be_absent")),
        Claim::new(
            "soulseek.search.entry_code_zero_rejects",
            "a file entry whose code byte is 0 rejects the whole message",
            Tier::Derived,
        )
        .with(Evidence::probe("SLSKPROTOCOL.md Peer Code 9: 'Reject message if value is 0'"))
        .with(Evidence::probe("tests/codec.rs::a_file_entry_with_code_zero_rejects_the_message, with a code-1 control that must parse")),
        Claim::new(
            "soulseek.zlib.is_zlib_not_gzip",
            "the compression is zlib (RFC 1950) over DEFLATE (RFC 1951), with a 78 xx header and an Adler-32 trailer",
            Tier::Measured,
        )
        .with(Evidence::probe("tests/zlib_external.rs: six streams produced by CPython zlib.compress(data, 9) all decompress to the original"))
        .with(Evidence::probe("two of those streams use dynamic Huffman blocks (BTYPE=2), which this crate's encoder never emits"))
        .with(Evidence::probe("tests/inflate_strictness.rs::adler32_matches_pythons_value")),
        Claim::new(
            "soulseek.zlib.rejects_corruption",
            "a stored block with an inconsistent NLEN, a reserved BTYPE=3, a distance reaching before the output, and a wrong Adler-32 are each refused",
            Tier::Measured,
        )
        .with(Evidence::probe("tests/inflate_strictness.rs: each refusal tested on RAW DEFLATE so the Adler trailer cannot mask it"))
        .with(Evidence::probe("mutation: 'stored block complement unchecked', 'btype 3 allowed', 'adler unchecked' are each CAUGHT")),
        // -- not implemented, named so the module list cannot imply otherwise
        Claim::new(
            "soulseek.distributed",
            "UNVERIFIED, not implemented: the distributed searching network",
            Tier::Unverified,
        ),
        Claim::new(
            "soulseek.browse_and_shares",
            "UNVERIFIED, not implemented: share browsing and the shares reply",
            Tier::Unverified,
        ),
        Claim::new(
            "soulseek.transfers",
            "UNVERIFIED, not implemented: file transfer negotiation and the transfer connection type",
            Tier::Unverified,
        ),
        Claim::new(
            "soulseek.live",
            "UNVERIFIED: nothing here has been exercised against a live Soulseek server or peer; every check is against the spec document and generated bytes",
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
        "soulseek.distributed",
        "soulseek.browse_and_shares",
        "soulseek.transfers",
        "soulseek.live",
    ] {
        assert!(unverified.contains(&must), "{must} must be declared Unverified");
    }
}
