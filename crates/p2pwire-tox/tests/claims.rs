//! Tox's evidence rule.
//!
//! Two witnesses, and they cover different halves:
//!
//! * **libsodium 1.0.22** for the crypto. It is not a convenience — the spec names its
//!   functions (`crypto_box_keypair`, `crypto_scalarmult_base`, `crypto_box_beforenm`,
//!   `crypto_box_afternm`). `/tmp/toxvec.c` was compiled and run on this host to produce
//!   every pinned string in `tests/against_libsodium.rs`.
//! * **c-toxcore** for the nonce, because libsodium and the spec disagree there and
//!   c-toxcore is the implementation that had to choose. Its `increment_nonce_number` walks
//!   from byte 23 down to 0 and carries upward, which is big-endian, matching the spec.
//!
//! One mutant survives and is named below as provably equivalent rather than counted as a
//! catch.

use p2pwire_core::{Claim, Evidence, Tier};

#[test]
fn every_claim_of_this_crate_obeys_the_evidence_rule() {
    let claims = [
        Claim::new(
            "tox.box.is_nacl_crypto_box",
            "keys, combined keys and sealing are NaCl crypto_box: X25519, then HSalsa20 with a zero nonce, then XSalsa20-Poly1305 with the MAC prepended",
            Tier::Derived,
        )
        .with(Evidence::probe("TokTok spec.md 'Combined Key': 'A Combined Key is computed from a Secret Key and a Public Key using the NaCl function crypto_box_beforenm'"))
        .with(Evidence::probe("libsodium 1.0.22 on this host, driven by /tmp/toxvec.c: sk1/pk1, sk2/pk2, k12, and the sealed ciphertext all reproduce byte for byte"))
        .with(Evidence::probe("tests/against_libsodium.rs::scalarmult_base_reproduces_libsodiums_public_keys"))
        .with(Evidence::probe("tests/against_libsodium.rs::beforenm_reproduces_libsodiums_combined_key_in_both_directions"))
        .with(Evidence::probe("tests/against_libsodium.rs::seal_reproduces_libsodiums_ciphertext_byte_for_byte"))
        .with(Evidence::probe("mutation: 'beforenm skips hsalsa20' and 'beforenm uses the non-zero nonce' are both CAUGHT"))
        .with(Evidence::probe("HAZARD recorded: salsa20's hsalsa generic parameter is DOUBLE-rounds (XSalsa20 = XSalsaCore<U10>), so U20 computes 40 rounds and matches nothing - caught by the libsodium vector, not by review")),
        Claim::new(
            "tox.box.is_symmetric",
            "the combined key from (SK1, PK2) equals the key from (SK2, PK1), which is what lets one key serve both directions",
            Tier::Derived,
        )
        .with(Evidence::probe("TokTok spec.md 'Combined Key' states the symmetry explicitly"))
        .with(Evidence::probe("tests/against_libsodium.rs::beforenm_reproduces_libsodiums_combined_key_in_both_directions asserts both directions equal libsodium's k12"))
        .with(Evidence::probe("tests/against_libsodium.rs additionally asserts the combined key is NOT the raw X25519 point, so a skipped HSalsa20 cannot pass")),
        Claim::new(
            "tox.box.mac_is_prepended_and_required",
            "the Poly1305 MAC is prepended, adds exactly 16 bytes, and a single flipped bit anywhere in the sealed buffer is refused",
            Tier::Derived,
        )
        .with(Evidence::probe("libsodium's 11-byte plaintext sealed to 27 bytes, and the same tampered buffer that libsodium answered REFUSED is refused here"))
        .with(Evidence::probe("tests/against_libsodium.rs::a_single_bit_flip_in_the_ciphertext_is_refused_by_the_mac"))
        .with(Evidence::probe("tests/against_libsodium.rs::an_empty_plaintext_seals_to_exactly_sixteen_bytes"))
        .with(Evidence::probe("mutation: 'mac not verified on open', 'verify compared but ignored', 'mac appended not prepended' are all CAUGHT")),
        Claim::new(
            "tox.nonce.increment_is_big_endian",
            "a nonce increments as a big-endian number, carrying from byte 23 toward byte 0, and wraps to zero at the maximum",
            Tier::Derived,
        )
        .with(Evidence::probe("TokTok spec.md 'Nonce': 'A nonce is incremented by interpreting it as a Big Endian number and adding 1. If the nonce has the maximum value, the value after the increment is 0.'"))
        .with(Evidence::probe("c-toxcore toxcore/crypto_core.c increment_nonce_number: the addend is written into bytes 20-23 big-endian and the loop runs for (i = NONCEBYTES; i != 0; --i), carrying from byte 23 downward"))
        .with(Evidence::probe("tests/against_libsodium.rs::increment_is_big_endian_like_the_spec_and_c_toxcore"))
        .with(Evidence::probe("tests/against_libsodium.rs::increment_wraps_to_zero_at_the_maximum"))
        .with(Evidence::probe("DIVERGENCE recorded, not papered over: libsodium's sodium_increment is LITTLE-endian and produces 01000000...ffff for the same input, which this crate must not produce; tests/against_libsodium.rs::increment_does_not_behave_like_libsodiums_sodium_increment asserts against libsodium's exact bytes"))
        .with(Evidence::probe("mutation: 'nonce increment little-endian' and 'nonce increment_by drops the addend' are both CAUGHT")),
        Claim::new(
            "tox.packed_node.format",
            "a packed node is one IP-type byte, 4 or 16 address bytes, a big-endian port and a 32-byte key: 39 bytes for IPv4 and 51 for IPv6",
            Tier::Derived,
        )
        .with(Evidence::probe("TokTok spec.md 'Node Info (packed node format)' table, and 'An IPv4 node is 39 bytes, an IPv6 node is 51 bytes'"))
        .with(Evidence::probe("tests/against_libsodium.rs::the_ip_type_values_are_the_four_the_spec_tabulates pins 0x02/0x0a/0x82/0x8a (2/10/130/138)"))
        .with(Evidence::probe("tests/against_libsodium.rs::an_ipv4_node_is_39_bytes_and_an_ipv6_node_is_51"))
        .with(Evidence::probe("tests/against_libsodium.rs::the_transport_bit_is_not_part_of_the_address_family - family is 10 for 0x8a, not 138"))
        .with(Evidence::probe("mutation: 'port little-endian' and 'address family unmasked on read' are both CAUGHT")),
        Claim::new(
            "tox.packed_node.mask_mutant_is_equivalent",
            "the encoder's '& 0x7f' on the address family is provably redundant, so its mutant survives and that is recorded rather than hidden",
            Tier::Derived,
        )
        .with(Evidence::probe("HostAddress::family() returns only the literal 2 or 10, so both are already 7-bit and the mask cannot change any byte"))
        .with(Evidence::probe("mutation 'transport bit masked out' SURVIVES by equivalence: the field is genuinely 7 bits wide, but this enum cannot produce a value that needs truncating"))
        .with(Evidence::probe("the mask is kept as an assertion of the field's width, in the same spirit as the bencode re-encode span: defence in depth, not load-bearing")),
        Claim::new(
            "tox.nodes_response.count_must_match",
            "a Nodes Response's declared count must equal the nodes actually present and must not exceed 4",
            Tier::Derived,
        )
        .with(Evidence::probe("TokTok spec.md 'Nodes Response (0x04)': a 1-byte count, maximum 4, then the nodes in packed format"))
        .with(Evidence::probe("tests/against_libsodium.rs::a_nodes_response_whose_count_disagrees_with_its_bytes_is_refused covers both directions of the lie"))
        .with(Evidence::probe("mutation: 'count byte trusted over bytes' and 'max nodes unchecked' are both CAUGHT")),
        Claim::new(
            "tox.rpc.request_id_is_last",
            "an RPC payload carries its 8-byte big-endian request id AFTER the service payload, not before",
            Tier::Derived,
        )
        .with(Evidence::probe("TokTok spec.md 'RPC Services' table, which lists Payload then Request ID"))
        .with(Evidence::probe("tests/against_libsodium.rs::the_rpc_request_id_goes_last_not_first"))
        .with(Evidence::probe("mutation: 'rpc id read first' is CAUGHT")),
        Claim::new(
            "tox.lan_discovery.type_byte_is_0x21",
            "the LAN Discovery type byte is 33 decimal, which is 0x21 - the same byte as the packet kind, not 0x33",
            Tier::Derived,
        )
        .with(Evidence::probe("TokTok spec.md 'LAN discovery' table: '1 | uint8_t (33)'; the Packet Kind table lists LAN Discovery as 0x21"))
        .with(Evidence::probe("tests/against_libsodium.rs::the_lan_discovery_type_byte_is_hex_21_which_is_decimal_33 asserts 0x21 == 33"))
        .with(Evidence::probe("tests/against_libsodium.rs::a_lan_discovery_packet_with_a_different_type_byte_is_refused includes 0x33 as the wrong value, which is the mistake the equality catches"))
        .with(Evidence::probe("mutation: 'lan type 0x33' is CAUGHT")),
        Claim::new(
            "tox.ping_flag_prevents_reflection",
            "a ping payload's one-byte request/response flag exists so that an encrypted request is not also a valid response",
            Tier::Derived,
        )
        .with(Evidence::probe("TokTok spec.md 'Ping Service': 'The one byte boolean inside the encrypted payload is added to prevent peers from creating a valid Ping Response from a Ping Request without decrypting the packet'"))
        .with(Evidence::probe("tests/against_libsodium.rs::the_ping_flag_exists_so_a_request_cannot_be_reflected_as_a_response"))
        .with(Evidence::probe("mutation: 'ping flag 2 accepted' is CAUGHT")),
        Claim::new(
            "tox.bootstrap_request_is_78_bytes",
            "a Bootstrap Info request is exactly 78 bytes with 0xf0 first; the remaining bytes are ignored",
            Tier::Derived,
        )
        .with(Evidence::probe("TokTok spec.md 'DHT Bootstrap Info (0xf0)'"))
        .with(Evidence::probe("tests/against_libsodium.rs::a_bootstrap_request_is_exactly_seventy_eight_bytes covers 77, 78 and 79"))
        .with(Evidence::probe("mutation: 'bootstrap length not checked' is CAUGHT")),
        Claim::new(
            "tox.packet_kind.table",
            "the 21 top-level packet kinds are exactly the spec's exhaustive table, with no invented values and none missing",
            Tier::Derived,
        )
        .with(Evidence::probe("TokTok spec.md 'Packet Kind', described as 'an exhaustive list of top level packet kind names and their number'"))
        .with(Evidence::probe("tests/against_libsodium.rs::the_packet_kind_table_is_the_specs_own compares all 21 against the table it restates")),
        Claim::new(
            "tox.seed_keypair_is_not_libsodiums",
            "KeyPair::from_secret is NOT libsodium's crypto_box_seed_keypair: that function hashes and clamps a seed, while this uses the secret bytes directly",
            Tier::Derived,
        )
        .with(Evidence::probe("libsodium crypto_box_seed_keypair on seed 000102...1f produced spk 4701d084... and ssk 3d94eea4..., which differ from the from_secret result for the same bytes"))
        .with(Evidence::probe("stated so no caller assumes the two are interchangeable: the API is not tested against that vector because it does not claim to implement that function")),
        // -- not implemented, named so the module list cannot imply anything more
        Claim::new(
            "tox.handshake_and_messenger",
            "UNVERIFIED, not implemented: the Crypto Handshake (0x1a) and Crypto Data (0x1b) layers, the whole Messenger module, file transfer, and friend requests",
            Tier::Unverified,
        ),
        Claim::new(
            "tox.onion_and_announce",
            "UNVERIFIED, not implemented: the onion routing packets (0x80-0x8e), announce, DHT Request (0x20), cookie packets and hole punching",
            Tier::Unverified,
        ),
        Claim::new(
            "tox.dht_search",
            "UNVERIFIED, not implemented: DHT search state, k-buckets, the distance metric, and the periodic Nodes Request schedule - this crate frames nodes, it does not route them",
            Tier::Unverified,
        ),
        Claim::new(
            "tox.live",
            "UNVERIFIED: nothing here has been run against a live Tox node or libsodium's NaCl box with a real handshake; the witnesses are libsodium and c-toxcore's source",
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
        "tox.handshake_and_messenger",
        "tox.onion_and_announce",
        "tox.dht_search",
        "tox.live",
    ] {
        assert!(unverified.contains(&must), "{must} must be declared Unverified");
    }
}
