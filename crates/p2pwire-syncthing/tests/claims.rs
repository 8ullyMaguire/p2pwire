//! What this crate claims about Syncthing's BEP, and what proves each claim.
//!
//! This crate is unusual in the workspace in having a **live oracle**: the real `syncthing`
//! binary (v2.1.7) is installed on this host, so the device-ID transform is checked against the
//! program that defines it rather than against a remembered string.

use p2pwire_core::evidence::{Claim, Evidence, Tier};

#[test]
fn syncthing_claims_are_backed_by_the_spec_or_the_real_binary() {
    let claims = vec![
        Claim::new(
            "syncthing.deviceid.algorithm",
            "a device ID is the base32 of the certificate SHA-256 with four check characters \
             interleaved one per 13-character block, then grouped into eight dash-separated runs \
             of seven",
            Tier::Measured,
        )
        .with(Evidence::probe(
            "syncthing v2.1.7: cert SHA-256 8073bffe...2fc6ca -> \
             QBZ377Q-4QAQGID-OISH7NU-NMSS4SN-6MTYBZ6-AFZARYB-2T65CO5-JPY3FAU; the pair was \
             produced by `syncthing generate` then `openssl x509 -fingerprint -sha256` and \
             `syncthing device-id`, and is asserted in \
             a_device_id_matches_the_real_syncthing_binary_for_a_real_certificate",
        ))
        .with(Evidence::probe(
            "the ignored test the_real_syncthing_binary_agrees_with_this_crate_on_a_real_certificate \
             generates a fresh cert at run time, hashes it independently and compares, so a \
             change in either implementation fails it",
        )),
        Claim::new(
            "syncthing.deviceid.luhn_is_not_luhn",
            "the check character is not the Luhn algorithm and runs left to right, and the \
             check characters are interleaved per 13-character block rather than appended",
            Tier::Measured,
        )
        .with(Evidence::spec(
            "syncthing/syncthing lib/protocol/luhn.go: 'Doesn't follow the actual Luhn \
             algorithm', and luhnify() in deviceid.go splits into four 13-character blocks",
        ))
        .with(Evidence::probe(
            "both were wrong in the first version of this crate and the live vector caught them: \
             the output was QBZ377Q-4QAQGIO-ISH7NUN-... - the right shape and length, entirely \
             the wrong content",
        )),
        Claim::new(
            "syncthing.deviceid.direction_is_immaterial_at_length_13",
            "given the 13-character blocking, reading the check sum left-to-right and \
             right-to-left produce the same character, so the direction mutant is equivalent",
            Tier::Derived,
        )
        .with(Evidence::probe(
            "brute force over 20,000 random 13-character blocks: 0 disagreements; over 2,000 \
             random 12-character blocks: 1,945 disagreements. Pinned by \
             a_thirteen_character_block_makes_the_luhn_direction_immaterial, which would fail if \
             the block length ever became even",
        )),
        Claim::new(
            "syncthing.deviceid.typo_corrections",
            "parsing a device ID accepts 0->O, 1->I and 8->B, and ignores dashes and spaces",
            Tier::Measured,
        )
        .with(Evidence::spec(
            "syncthing/syncthing lib/protocol/deviceid.go, untypeoify(): 0->O, 1->I, 8->B, and \
             unchunkify() strips dashes and spaces",
        ))
        .with(Evidence::probe(
            "a_device_id_accepts_the_three_typo_corrections_syncthing_accepts reads the same hash \
             from a 0/1-substituted string",
        )),
        Claim::new(
            "syncthing.preauth.magic",
            "the pre-authentication magic number is 0x2EA7D90B, written little-endian, followed \
             by an int16 payload length",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "docs.syncthing.net/specs/bep-v1.html, 'Pre-authentication messages': 'Hello messages \
             MUST be prefixed with an int32 containing the magic number 0x2EA7D90B, followed by \
             an int16 representing the size of the message'",
        ))
        .with(Evidence::probe(
            "write_hello_framing emits 0b d9 a7 2e; a byte-swapped MAGIC is caught",
        )),
        Claim::new(
            "syncthing.postauth.framing",
            "a post-auth message is a uint16 header length, then a Header protobuf with type and \
             compression, then the body, and a Ping has an empty body",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "bep-v1.html, 'Post-authentication Messages': `message Header { MessageType type = 1; \
             MessageCompression compression = 2; }`",
        ))
        .with(Evidence::probe(
            "a ping encodes as 02 00 08 06 and decodes consuming exactly four bytes; every prefix \
             of that frame is refused rather than partially decoded",
        )),
        Claim::new(
            "syncthing.postauth.message_types",
            "the eight message types are CLUSTER_CONFIG 0, INDEX 1, INDEX_UPDATE 2, REQUEST 3, \
             RESPONSE 4, DOWNLOAD_PROGRESS 5, PING 6, CLOSE 7",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "bep-v1.html's MessageType enum, and the same numbers in syncthing/syncthing \
             proto/bep/bep.proto",
        ))
        .with(Evidence::probe(
            "a_message_type_of_seven_is_close_not_ping encodes each variant and reads the wire \
             varint back, so an enum/wire mismatch cannot hide behind an identity assertion",
        )),
        Claim::new(
            "syncthing.protobuf.canonical_varint",
            "varints are decoded canonically: a redundant continuation byte is refused, as is \
             anything longer than ten bytes or a tenth byte above 1",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "protobuf's wire format: a varint may not exceed ten bytes for a u64, and minimal \
             encoding is required for a canonical message",
        ))
        .with(Evidence::probe(
            "0x80 0x00 (zero, non-canonical) is refused; a ten-byte varint whose last byte is 2 \
             is refused; the largest legal ten-byte varint is accepted",
        )),
        Claim::new(
            "syncthing.what_is_not_here",
            "UNVERIFIED, not implemented: TLS and QUIC transport, discovery, the ClusterConfig / \
             Index / IndexUpdate / Request / Response / DownloadProgress message BODIES, LZ4 \
             compression, and any file transfer. Only the framing and the device ID are covered.",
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
    assert_eq!(
        unverified,
        vec!["syncthing.what_is_not_here"],
        "exactly one claim is the not-implemented list, and it must stay visible"
    );
}
