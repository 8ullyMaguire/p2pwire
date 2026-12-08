//! What this crate claims about RetroShare, and what proves each claim.
//!
//! The artefact is libretroshare's source, read from
//! <https://github.com/RetroShare/libretroshare>: `serialiser/rsserial.cc`, `rsserial.h`,
//! `rsbaseserial.cc`, `rsitems/rsitem.h`. RetroShare has no wire-protocol document, and its
//! friend-to-friend design means interoperating needs a peer's certificate as well as the format -
//! so nothing here is Measured against a live peer, and the vectors are Derived from the source.
//! RetroShare is not installed on this host.

use p2pwire_core::evidence::{Claim, Evidence, Tier};

#[test]
fn retroshare_claims_are_backed_by_libretroshares_source() {
    let claims = vec![
        Claim::new(
            "retroshare.header_layout",
            "an RsItem starts with an 8-byte header: a 4-byte type word then a 4-byte size, both \
             big-endian",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "rsserial.cc: setRsItemHeader writes type at offset 0 then pktsize at offset 4, each \
             through setRawUInt32; rsbaseserial.cc's setRawUInt32 is 'uint32_t netorder_num = \
             htonl(in)'; getRsPktBaseSize() returns '8 /* 4 + 4 */'",
        ))
        .with(Evidence::probe(
            "the_header_is_eight_bytes_type_then_size_both_big_endian pins the bytes. Writing or \
             reading the type little-endian, and the size little-endian, are each caught",
        )),
        Claim::new(
            "retroshare.size_includes_header",
            "the declared size counts the 8-byte header, so a 100-byte payload is a 108-byte \
             packet and an empty payload is an 8-byte one",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "gxs/rsgxsdata.cc and rsserializer.cc both call \
             setRsItemHeader(data, tlvsize, item->PacketId(), tlvsize) - one value for the buffer \
             size AND the declared size - and RsSerialiser::deserialise rejects a packet whose \
             declared size exceeds the bytes available",
        ))
        .with(Evidence::probe(
            "the_declared_size_includes_the_header and an_empty_payload_is_an_eight_byte_packet. \
             Computing the size as the payload length is caught",
        )),
        Claim::new(
            "retroshare.max_serial_size",
            "a packet is at most 262143 bytes (2^18 - 1), refused on both encode and decode",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "rsserial.h: 'static constexpr uint32_t MAX_SERIAL_SIZE = 262143; /* 2^18 -1 */', \
             commented 'Remember that every pqistreamer allocates an input buffer of this size!'",
        ))
        .with(Evidence::probe(
            "a_packet_above_max_serial_size_is_refused checks both sides and the exact boundary. \
             Off-by-one on the constant, and dropping either cap, are caught",
        )),
        Claim::new(
            "retroshare.type_word",
            "the type word packs version, class, type and subtype as four bytes, most significant \
             first",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "rsitem.h: 'type = (ver << 24) + (cls << 16) + (t << 8) + subtype', with \
             PacketVersion/Class/Type/SubType extracting those bytes",
        ))
        .with(Evidence::probe(
            "the_type_word_packs_version_class_type_and_subtype pins 0xABCDEF12 in both directions",
        )),
        Claim::new(
            "retroshare.service_is_the_middle_bits",
            "PacketService is the middle 16 bits - class and type - not the low 16",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "rsserial.cc: 'uint16_t RsItem::PacketService() const { return (type >> 8) & 0xFFFF; }'",
        ))
        .with(Evidence::probe(
            "the_type_word_packs_version_class_type_and_subtype asserts service() == 0xCDEF; \
             taking the low 16 bits instead is caught",
        )),
        Claim::new(
            "retroshare.serialiser_matching",
            "a type matches a serialiser by masking progressively: subtype off, then type, then all \
             but the version",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "RsSerialiser::serialise: 'uint32_t type = (item->PacketId() & 0xFFFFFF00)', then \
             'type &= 0xFFFF0000', then 'type &= 0xFF000000'",
        ))
        .with(Evidence::probe(
            "a_type_is_matched_by_progressive_masking pins all three steps. Keeping the subtype at \
             step 0, and reversing the order, are both caught",
        )),
        Claim::new(
            "retroshare.strings_are_length_prefixed",
            "a serialised string is a 16-bit length then its bytes, with no NUL terminator, so an \
             embedded NUL is data",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "rsbaseserial.cc's string writers prefix a uint16 length; the length is what carries \
             the size",
        ))
        .with(Evidence::probe(
            "a_string_is_a_16_bit_length_then_its_bytes and \
             a_string_with_an_embedded_nul_round_trips_intact. Reading the length little-endian, \
             dropping the length cap, and letting a length prefix overrun the buffer are all \
             caught",
        )),
        Claim::new(
            "retroshare.what_is_not_here",
            "UNVERIFIED, not implemented: PGP certificate exchange and authentication, the TCP and \
             UDP transports, the GXS group/topic layers, and every individual item type's payload. \
             Nothing here is Measured against a running RetroShare peer - it is not installed on \
             this host, and interoperating would need a peer's certificate as well as the format.",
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
    assert_eq!(unverified, vec!["retroshare.what_is_not_here"]);
}
