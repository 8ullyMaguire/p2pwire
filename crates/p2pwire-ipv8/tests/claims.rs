//! What this crate claims about IPv8, and what proves each claim.
//!
//! The artefact is py-ipv8's source, read from <https://github.com/Tribler/py-ipv8>: `community.py`,
//! `lazy_community.py`, `messaging/serialization.py`, `messaging/payload_headers.py`,
//! `keyvault/`. Tribler's own protocol is not a wire format - it is a set of communities over this
//! one - so this crate pins the multiplexing layer and says so.
//!
//! Nothing is Measured against a live Tribler peer; the vectors are Derived from the source that
//! writes and reads the datagrams. The one external cross-check available is that the tunnel
//! community id `81ded073...` is a published constant, and the test uses it verbatim.

use p2pwire_core::evidence::{Claim, Evidence, Tier};

#[test]
fn ipv8_claims_are_backed_by_py_ipv8s_source() {
    let claims = vec![
        Claim::new(
            "ipv8.prefix_layout",
            "every IPv8 packet begins with a 22-byte prefix: 0x00, a version byte, and a 20-byte \
             community id",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "community.py: 'self._prefix = b\"\\x00\" + self.version + self.community_id' with \
             'version = b\"\\x02\"' on the base Community and community_id unhexlified from 40 \
             hex characters (e.g. the tunnel community's 81ded07332bdc775aa5a46f96de9f8f390bbc9f3)",
        ))
        .with(Evidence::probe(
            "the_prefix_is_a_zero_a_version_and_a_twenty_byte_community_id pins all 22 bytes, and \
             a_prefix_without_its_leading_zero_is_refused_at_construction",
        )),
        Claim::new(
            "ipv8.message_id_at_22_body_at_23",
            "the message id is byte 22 and the body begins at 23",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "community.py: 'msg_id = data[22]'; lazy_community.py: \
             'self.serializer.unpack_serializable(BinMemberAuthenticationPayload, data, offset=23)'",
        ))
        .with(Evidence::probe(
            "the_message_id_is_byte_22_and_the_body_starts_at_23. Shifting the message id is caught",
        )),
        Claim::new(
            "ipv8.prefix_is_compared_not_parsed",
            "a packet from another community is foreign, not malformed",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "community.py's on_packet: 'if self._prefix != data[:22]: return'",
        ))
        .with(Evidence::probe(
            "the_community_prefix_is_checked_not_parsed checks a differing community id, a \
             differing version, and a non-zero first byte",
        )),
        Claim::new(
            "ipv8.all_integers_big_endian",
            "every integer on the wire is big-endian, including the distribution payload's Lamport \
             stamp",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "serialization.py's packer table: '\"H\": DefaultStruct(\">H\")', '\"Q\": \
             DefaultStruct(\">Q\")', '\"varlenH\": VarLen(\">H\")' - every format string begins \
             with '>'",
        ))
        .with(Evidence::probe(
            "integers_in_the_body_are_big_endian catches little-endian on put_u64, get_u64 and the \
             varlenH length",
        )),
        Claim::new(
            "ipv8.auth_then_dist_then_payload",
            "the body is the auth block (a varlenH public key), the distribution block (a uint64 \
             Lamport stamp) and the payload - so the payload does not start at a fixed offset",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "payload_headers.py: BinMemberAuthenticationPayload.format_list = \
             ['varlenH'] and GlobalTimeDistributionPayload.format_list = ['Q']; lazy_community.py \
             packs them in that order",
        ))
        .with(Evidence::probe(
            "the_auth_block_ends_where_its_length_says_so_the_body_follows with a 74-byte key. An \
             off-by-one on the block length, a mis-written stamp, and a truncated key are caught",
        )),
        Claim::new(
            "ipv8.signature_is_the_tail",
            "the signature is appended after the body, and where the body ends can only be found \
             from the key's signature length - not by scanning",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "lazy_community.py _ez_pack appends \
             'default_eccrypto.create_signature(...)' to the packet; _verify_signature does \
             'remainder = data[2 + len(auth.public_key_bin):-signature_length]' with the length \
             from 'ec.get_signature_length(public_key)'",
        ))
        .with(Evidence::probe(
            "the_signature_is_the_tail_and_is_found_by_its_length_not_by_scanning. The body's first \
             two bytes are 0x0001 precisely so a scanning parser would be tempted; splitting by \
             length gives the right answer and a short body is refused",
        )),
        Claim::new(
            "ipv8.what_is_not_here",
            "UNVERIFIED, not implemented: Ed25519 signing and verification, curve25519 key \
             handling, the tunnel and DHT payloads, and the serializer's full format registry. \
             Nothing is Measured against a live Tribler peer - py-ipv8 is the only artefact here, \
             and no Tribler node is running on this host.",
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
    assert_eq!(unverified, vec!["ipv8.what_is_not_here"]);
}
