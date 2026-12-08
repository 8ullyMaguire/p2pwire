//! What this crate claims about OpenFT, and what proves each claim.
//!
//! The artefact is giFT OpenFT 0.2.1.6's source, read from Debian's source archive at
//! <https://sources.debian.org/src/gift-openft/> — specifically `src/ft_packet.c`,
//! `src/ft_packet.h` and `src/ft_protocol.h`. The original publishing sites are gone:
//! `openft.sourceforge.net` has no Wayback snapshot of `spec.html`
//! (`archived_snapshots: {}` from the availability API) and `github.com/giFT/openft` returns 404.
//!
//! No OpenFT node is running here, so nothing is Measured against a live peer; every vector is
//! Derived from the code that writes and reads the bytes.

use p2pwire_core::evidence::{Claim, Evidence, Tier};

#[test]
fn openft_claims_are_backed_by_gift_openfts_source() {
    let claims = vec![
        Claim::new(
            "openft.header_layout",
            "a packet is a big-endian uint16 payload length then a big-endian uint16 command",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "ft_packet.h: 'FT_PACKET_HEADER 4'; ft_packet.c ft_packet_serialize: 'len = \
             (uint16_t) htons((unsigned short)len); cmd = (uint16_t) htons((unsigned short)cmd); \
             memcpy(packet->data, &len, sizeof(len)); memcpy(packet->data + sizeof(len), &cmd, \
             sizeof(cmd))'; unserialize reads both with net_get16(..., TRUE)",
        ))
        .with(Evidence::probe(
            "the_header_is_a_big_endian_length_then_a_big_endian_command. Writing either field \
             little-endian is caught",
        )),
        Claim::new(
            "openft.length_excludes_header",
            "the declared length is the payload's alone; the packet is 4 bytes longer",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "ft_packet_serialize's 'if (s_len) *s_len = FT_PACKET_HEADER + \
             ft_packet_length(packet);' - the reported stream length adds the header, so the field \
             itself does not include it",
        ))
        .with(Evidence::probe(
            "the_length_excludes_the_header. Declaring payload+4 is caught",
        )),
        Claim::new(
            "openft.stream_flag_is_bit_15",
            "bit 15 of the command word is FT_PACKET_STREAM, and the command is the low 15 bits",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "ft_packet.h: 'FT_PACKET_STREAM (1 << 15)' with the comment 'OR'd with command to \
             indicate that the data stream in the packet actually belongs to a stream'; \
             ft_packet.c: 'FT_COMMAND_MASK (~((uint16_t)(FT_PACKET_STREAM)))', 'FT_FLAGS_MASK \
             (~FT_COMMAND_MASK)'",
        ))
        .with(Evidence::probe(
            "bit_fifteen_is_a_stream_flag_and_the_command_is_the_low_fifteen_bits asserts the flag \
             survives the command and vice versa; dropping the flag, forcing it, and letting the \
             command keep bit 15 are all caught",
        )),
        Claim::new(
            "openft.payload_ceiling_65279",
            "the largest payload is 65279 bytes, refused on both encode and decode, so the top 257 \
             values of the 16-bit range are unwritable",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "ft_packet.h: 'FT_PACKET_MAX 65279 / **< maximum data size in a packet */'; \
             ft_packet_unserialize: 'if (len > FT_PACKET_MAX || len + FT_PACKET_HEADER > data_len) \
             return NULL;'; also asserted in packet_resize",
        ))
        .with(Evidence::probe(
            "the_payload_ceiling_is_65279_not_65535 checks both sides at the exact boundary. Raising \
             the constant to 65535, and dropping either cap, are caught",
        )),
        Claim::new(
            "openft.command_vocabulary",
            "the command values are the source's, in three later groups starting at 100, 200 and \
             300",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "ft_protocol.h's ft_command_t: FT_VERSION_REQUEST = 0 through \
             FT_ACCEPT_TEST_RESPONSE (12); FT_CHILD_REQUEST = 100 through FT_PROMOTE_RESPONSE \
             (115); FT_SEARCH_REQUEST = 200 through FT_BROWSE_RESPONSE (203); FT_PUSH_REQUEST = \
             300 through FT_PUSH_FWD_RESPONSE (302)",
        ))
        .with(Evidence::probe(
            "the_handshake_commands_have_the_source_s_ordinals plus \
             every_command_round_trips_through_its_value, which walks all 36 and asserts each is \
             unique. Mapping a value to a neighbouring command is caught - that survivor is why \
             the round-trip test exists",
        )),
        Claim::new(
            "openft.what_is_not_here",
            "UNVERIFIED, not implemented: the bloom-filter search routing, the node cache and its \
             uptime ranking, the zlib stream compression negotiated by FT_NODECAP_*, and every \
             command's payload layout. No live OpenFT node was contacted - giFT is not installed \
             here and the network's original distribution sites are gone.",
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
    assert_eq!(unverified, vec!["openft.what_is_not_here"]);
}
