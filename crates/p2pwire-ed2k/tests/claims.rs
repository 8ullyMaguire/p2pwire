//! The workspace's evidence rule, applied to eD2K.
//!
//! The eD2K hash is not in a public specification the way ed3k is. It is
//! established by eMule/aMule's source and by what independent implementations
//! agree on, so the evidence here is of two kinds:
//!
//! * **Measured** — reproduced byte for byte by `rhash -E`, a separate
//!   implementation, with the values pinned in `tests/against_rhash.rs`. Also
//!   stated in aMule's `src/GapList.cpp` (`m_iPartCount = fileSize / PARTSIZE + 1`).
//! * **UNVERIFIED** — everything the crate does not implement, named explicitly so
//!   the module list cannot be read as more than it is. Nothing here has been
//!   checked against a live eMule on the wire.
//!
//! The distinction matters because eD2K is a reverse-engineered protocol with no
//! normative document. Claiming more than "an independent implementation agrees"
//! would be the mistake this file exists to prevent.

use p2pwire_core::{Claim, Evidence, Tier};

#[test]
fn every_claim_of_this_crate_obeys_the_evidence_rule() {
    let claims = [
        Claim::new(
            "ed2k.part_size",
            "the part size is 9,728,000 bytes (9500 KiB); eMule PT_FILESIZE hashing unit",
            Tier::Measured,
        )
        .with(Evidence::probe("rhash -E on files of PART_SIZE-1, PART_SIZE, PART_SIZE+1"))
        .with(Evidence::probe("aMule src/GapList.cpp: fileSize / PARTSIZE + 1")),
        Claim::new(
            "ed2k.part_count",
            "a file has size / PART_SIZE + 1 parts: an exact multiple gets an empty trailing part",
            Tier::Measured,
        )
        .with(Evidence::probe("rhash -E: 0 -> 1 part, 9,728,000 -> 2 parts, 19,456,000 -> 3 parts"))
        .with(Evidence::probe("rhash value 846cff3c... at exactly one part, pinned in tests/against_rhash.rs")),
        Claim::new(
            "ed2k.file_hash",
            "file hash = MD4(part_hash_0 ‖ … ‖ part_hash_n), except a one-part file whose file hash IS that part's hash",
            Tier::Measured,
        )
        .with(Evidence::probe("rhash -E: 16-byte file = MD4(file); 9,728,001 bytes = MD4(MD4(a) ‖ MD4(b))"))
        .with(Evidence::probe("6 pinned vectors in tests/against_rhash.rs")),
        Claim::new(
            "ed2k.user_hash",
            "16 bytes; ed3k derives it from a node ID by splicing, keeping eMule's marker bytes 5=14 and 14=111",
            Tier::Measured,
        )
        .with(Evidence::probe("ed3k spec §14.2 and vector cf617f44790ee97358c9d31741c16f2e"))
        .with(Evidence::probe("cross-checked against p2pwire-ed3k in crates/p2pwire-ed3k/tests/ed2k_cross_check.rs")),
        Claim::new(
            "ed2k.link",
            "ed2k://|file|name|size|hash|[h=aich]|/ — name percent-encoded, size and hash the last two fields",
            Tier::Derived,
        )
        .with(Evidence::probe("round-trip tests in src/link.rs; no capture of a real client's link")),
        Claim::new(
            "ed2k.frame",
            "TCP frame: 1 opcode byte, then a 4-byte little-endian length that counts the payload only; \
             not yet checked against a live eMule socket",
            Tier::Derived,
        )
        .with(Evidence::probe("by-hand vector in src/frame.rs::the_length_counts_the_payload_only")),
        Claim::new(
            "ed2k.obfuscation",
            "UNVERIFIED, not implemented: eMule's CryptLayer is said to wrap the same \
             frames in RC4 after a negotiated handshake; no capture exists here",
            Tier::Unverified,
        ),
        Claim::new(
            "ed2k.kad",
            "UNVERIFIED, not implemented: Kad is eD2K's distributed index over UDP with \
             its own packet set",
            Tier::Unverified,
        ),
        Claim::new(
            "ed2k.server_protocol",
            "UNVERIFIED, not implemented beyond opcode constants: server login, source \
             queries and the server's own message set",
            Tier::Unverified,
        ),
    ];

    for c in &claims {
        c.validate()
            .unwrap_or_else(|e| panic!("claim {} violates the evidence rule: {e}", c.id));
    }

    // The crate must not claim to implement what it does not. These names are the
    // protocol's major subsystems; each must appear above as Unverified.
    let unverified: Vec<&str> = claims
        .iter()
        .filter(|c| c.tier == Tier::Unverified)
        .map(|c| c.id.as_str())
        .collect();
    for must in ["ed2k.obfuscation", "ed2k.kad", "ed2k.server_protocol"] {
        assert!(
            unverified.contains(&must),
            "{must} must be declared Unverified while it is unimplemented"
        );
    }
}
