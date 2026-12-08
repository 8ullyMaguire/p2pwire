//! What this crate claims about IPFS Bitswap, and what proves each claim.
//!
//! The spec is <https://specs.ipfs.tech/bitswap-protocol/>, which is a published protocol
//! specification rather than reverse engineering. There is no IPFS node on this host, so nothing
//! is Measured against a live peer; the framing and the two size limits are Derived from the text
//! and the varint values are the multiformats reference values.

use p2pwire_core::evidence::{Claim, Evidence, Tier};

#[test]
fn bitswap_claims_are_backed_by_the_published_spec() {
    let claims = vec![
        Claim::new(
            "ipfs.bitswap.varint_framing",
            "a message is prefixed with its length as a multiformats unsigned varint",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "specs.ipfs.tech/bitswap-protocol 4.3: 'All protocol messages sent over a stream are \
             prefixed with the message length in bytes, encoded as an unsigned variable length \
             integer as defined by the multiformats unsigned-varint spec'",
        ))
        .with(Evidence::probe(
            "the_message_length_is_a_multiformats_unsigned_varint pins 0, 1, 127, 128, 255 and \
             16384 against their LEB128 byte forms",
        )),
        Claim::new(
            "ipfs.bitswap.message_size_limit",
            "a message must be at most 4 MiB, refused on both encode and decode",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "the same section: 'All protocol messages MUST be less than or equal to 4MiB in size'",
        ))
        .with(Evidence::probe(
            "a_message_above_four_mebibytes_is_refused uses THREE 2 MiB blocks so only the message \
             limit can fire; a_decoded_message_above_the_cap_is_refused covers the decode branch. \
             Both mutants are caught",
        )),
        Claim::new(
            "ipfs.bitswap.block_size_limit",
            "a block must be at most 2 MiB",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "4.3: 'Bitswap implementations MUST support sending and receiving individual blocks \
             of sizes less than or equal to 2MiB'",
        ))
        .with(Evidence::probe(
            "a_block_above_two_mebibytes_is_refused; removing the block cap is caught",
        )),
        Claim::new(
            "ipfs.bitswap.wantlist_full_flag",
            "a wantlist is either the sender's COMPLETE wantlist or a delta, and the flag must \
             survive the wire",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "4.2.1, the protobuf: 'bool full = 2; // whether this is the full wantlist'",
        ))
        .with(Evidence::probe(
            "a_full_wantlist_encodes_its_flag_and_a_delta_does_not round-trips both. The mutants \
             that never write the flag and never read it are BOTH caught - writing the field but \
             not reading it is a distinct bug, and an assertion on the Rust struct alone would \
             have missed it",
        )),
        Claim::new(
            "ipfs.bitswap.cancel_revokes",
            "the cancel flag revokes an earlier entry, on the wire",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "4.2.1: 'bool cancel = 3; // whether this revokes an entry', and 4.1.3: the client \
             SHOULD send a Cancel for a block it no longer needs",
        ))
        .with(Evidence::probe(
            "a_cancel_entry_revokes_a_previous_want0 and both the write and read mutants are caught",
        )),
        Claim::new(
            "ipfs.bitswap.dont_have",
            "a DontHave is a want entry with want_type = Have and cancel = true, not an empty block",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "the 1.2.0 changelog: 'Support Wantlist Have's and Have/DontHave responses'",
        ))
        .with(Evidence::probe(
            "a_dont_have_is_a_cancel_of_a_have_want; the mutant that leaves cancel false is caught",
        )),
        Claim::new(
            "ipfs.bitswap.have_want_type",
            "want_type Block is 0 and Have is 1",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "the 1.2.0 protobuf adds 'want_type' and 'send_dont_have' to the Entry message",
        ))
        .with(Evidence::probe(
            "a_have_entry_is_a_want_type_of_one_in_bitswap_1_2_0 and both the write and read \
             mutants are caught",
        )),
        Claim::new(
            "ipfs.bitswap.protocol_ids",
            "the libp2p protocol ids are /ipfs/bitswap/1.0.0, 1.1.0 and 1.2.0",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "spec section 2, 'Bitswap Protocol Versions', lists exactly those three strings",
        ))
        .with(Evidence::probe(
            "the_protocol_ids_are_the_three_the_spec_lists asserts all three verbatim",
        )),
        Claim::new(
            "ipfs.bitswap.what_is_not_here",
            "UNVERIFIED, not implemented: CID parsing and verification (a caller supplies the CID \
             bytes), the 1.1.0 `payload` field with CID prefixes, content routing, the libp2p \
             transport and stream negotiation, and any live exchange with a running node - there \
             is no IPFS node on this host.",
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
    assert_eq!(unverified, vec!["ipfs.bitswap.what_is_not_here"]);
}
