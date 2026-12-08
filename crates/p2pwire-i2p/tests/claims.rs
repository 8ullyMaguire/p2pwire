//! What this crate claims about I2P's I2NP, and what proves each claim.
//!
//! The normative artefacts are <https://i2p.net/spec/i2np> and
//! <https://i2p.net/en/docs/specs/common-structures/>, both published specifications. There is no
//! I2P router on this host, so nothing is Measured against a live peer; every claim is Derived
//! from the text, and the two checksum vectors are pinned to SHA-256's own published values.

use p2pwire_core::evidence::{Claim, Evidence, Tier};

#[test]
fn i2np_claims_are_backed_by_the_published_specs() {
    let claims = vec![
        Claim::new(
            "i2p.header.three_formats",
            "the I2NP header has three wire formats: 16-byte standard, 5-byte short SSU, 9-byte \
             short NTCP2/SSU2",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "i2np spec, I2NP Message Header: 'There are three separate formats used, depending on \
             context; one standard format, and two short format', with the byte diagrams giving \
             16, 5 and 9 bytes",
        ))
        .with(Evidence::probe(
            "each_format_refuses_a_buffer_that_is_too_short_for_it checks each format at exactly \
             its own length and one byte under; making the SSU format 9 bytes instead of 5 is \
             caught",
        )),
        Claim::new(
            "i2p.header.expiration_units",
            "the standard header's expiration is 8 bytes of MILLISECONDS; both short formats use \
             4 bytes of SECONDS",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "the same section: 'The short formats use a 4 byte expiration in seconds instead of an \
             8 byte expiration in milliseconds'",
        ))
        .with(Evidence::probe(
            "the_short_header_expiration_is_seconds_not_milliseconds asserts the value is stored \
             unmultiplied and the flag is set; scaling it to milliseconds on parse is caught. \
             a_header_claiming_milliseconds_cannot_be_written_in_a_short_format refuses to              convert the other way, so neither direction is silent",
        )),
        Claim::new(
            "i2p.header.standard_fields",
            "type(1) message-id(4) expiration(8) size(2) checksum(1), all big-endian",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "the standard byte diagram, plus common-structures: 'Integer: 1 to 8 bytes in network \
             byte order (big endian)'",
        ))
        .with(Evidence::probe(
            "the_standard_header_is_sixteen_bytes_and_big_endian pins every field from \
             0xDEADBEEF and a millisecond timestamp; writing the message id little-endian is \
             caught",
        )),
        Claim::new(
            "i2p.header.ssu_has_no_message_id",
            "the 5-byte SSU short header carries only the type and a seconds expiration",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "the Short (SSU, 5 bytes) diagram shows type and short_expiration only, and the notes \
             say 'the message id and size are incorporated in the SSU data packet format'",
        ))
        .with(Evidence::probe(
            "the_obsolete_ssu_short_header_has_no_message_id asserts size and checksum are None \
             and the expiration is the four bytes after the type",
        )),
        Claim::new(
            "i2p.checksum",
            "the header's checksum is SHA-256 of the payload, truncated to its first byte",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "the header contents: 'chks: checksum of the payload, SHA256 hash truncated to the \
             first byte'",
        ))
        .with(Evidence::probe(
            "the_checksum_is_the_first_byte_of_the_payloads_sha256 pins it against SHA-256's own \
             published digests: sha256(\"\") begins e3b0c442 so the byte is 0xe3, and \
             sha256(\"abc\") begins ba7816bf so it is 0xba. Taking a different byte is caught, as \
             is a require_checksum that never fails",
        )),
        Claim::new(
            "i2p.message_types",
            "the type numbers are the spec's table: 0, 1, 2, 3, 10, 11, 18, 19, 20, 21, 22, 23, \
             24, 25, 26, 224-254, 255",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "the Messages table",
        ))
        .with(Evidence::probe(
            "the_message_type_numbers_are_the_specs_table pins all sixteen named codes and 255, and \
             the_experimental_range_is_a_range_not_a_list checks 224 through 254 plus both \
             boundaries. Widening the range to 200 and unl labelling 255 are both caught",
        )),
        Claim::new(
            "i2p.tunneldata_fixed_length",
            "TunnelData's payload is fixed at 1024 bytes and its tunnel id is nonzero",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "the TunnelData contents: 'data: 1024 bytes, payload data.. fixed to 1024 bytes' and \
             'tunnelId: 4 byte TunnelId, ... nonzero'",
        ))
        .with(Evidence::probe(
            "tunnel_data_is_a_four_byte_tunnel_id_and_exactly_1024_bytes rejects 1023 and 1025; \
             accepting a longer payload and skipping the zero check are both caught",
        )),
        Claim::new(
            "i2p.tunnelgateway_payload",
            "TunnelGateway is tunnel-id(4) length(2) payload, and the payload's declared length \
             must equal what follows",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "the TunnelGateway contents, and the note: 'The payload is an I2NP message with a \
             standard 16-byte header'",
        ))
        .with(Evidence::probe(
            "a_tunnel_gateway_carries_a_16_bit_length_and_a_full_standard_header_inside parses the \
             inner standard header back out; a_tunnel_gateways_declared_length_must_match_what_follows \
             and a_tunnel_gateway_shorter_than_its_declared_length_is_refused_too cover both \
             directions. A length read little-endian, and a comparison that accepts a longer \
             payload, are both caught",
        )),
        Claim::new(
            "i2p.what_is_not_here",
            "UNVERIFIED, not implemented: the bodies of DatabaseStore, DatabaseLookup, \
             DatabaseSearchReply, DeliveryStatus, Garlic and the four tunnel-build messages; the \
             tunnel message layer's own delivery instructions (a DIFFERENT format from garlic \
             cloves', which the spec warns about); the NTCP2 and SSU2 transports; and any live \
             session with a router - there is no I2P router on this host, so nothing here is \
             Measured.",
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
    assert_eq!(unverified, vec!["i2p.what_is_not_here"]);
}
