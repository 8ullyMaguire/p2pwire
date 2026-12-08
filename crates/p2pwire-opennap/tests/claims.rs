//! What this crate claims about OpenNap, and what proves each claim.
//!
//! The source is the OpenNap specification as republished by the WinMX community, which is
//! itself the 2000-2001 reverse engineering of Napster client/server traffic. It is a
//! **specification of observed behaviour**, not an IETF document, so nothing here can be
//! "Measured" against a live server: no OpenNap server is running on this host and the per-packet
//! pages that would document the password digest are gone (HTTP 410). The framing and the type
//! numbers are quoted from the text and are Derived from it.

use p2pwire_core::evidence::{Claim, Evidence, Tier};

#[test]
fn opennap_claims_are_backed_by_the_published_specification() {
    let claims = vec![
        Claim::new(
            "opennap.framing.length_covers_data_only",
            "a packet is a two-byte little-endian data length, a two-byte little-endian type, then \
             the data, and the length does NOT include the four-byte header",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "winmxworld.com/tutorials/ourmx_opennap_protocol.html: '<Packet Length> specifies the \
             length in bytes of the <data> portion of the message'",
        ))
        .with(Evidence::probe(
            "the_length_field_covers_the_data_but_not_the_four_byte_header asserts the length \
             equals data.len() and that a mutant adding 4 is caught",
        )),
        Claim::new(
            "opennap.framing.little_endian",
            "both header fields are little-endian, so type 301 is 0x2d 0x01 on the wire",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "the same page: '<Packet Length> and <Packet Type> are in little-endian format [...] \
             the number 1 as {0x01, 0x00} and 256 as {0x00, 0x01}'",
        ))
        .with(Evidence::probe(
            "a_packet_type_of_301_is_0x2d_0x01_on_the_wire and \
             the_length_and_type_are_two_little_endian_u16s; both byte orders are mutated and \
             caught",
        )),
        Claim::new(
            "opennap.framing.reject_oversize",
            "a declared length larger than the buffer is refused, and a declared length above \
             the cap is refused before any allocation",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "the same page: 'Measures should be employed to reject packets exceeding the length \
             specified as these can cause unwanted buffer overflows'",
        ))
        .with(Evidence::probe(
            "a_declared_length_that_disagrees_with_the_buffer_is_refused and \
             a_declared_length_above_the_cap_is_refused_before_any_allocation; removing the cap \
             is caught",
        )),
        Claim::new(
            "opennap.types.modelled_subset",
            "the twenty packet types this crate models carry the numbers the specification's \
             index gives",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "the page's Packet Type Index, e.g. '0x02 Client to Server Registered Login \
             Request', '0xC8 Search Query Request', '0x13C Disconnection Notification'",
        ))
        .with(Evidence::probe(
            "every_modelled_packet_type_round_trips_through_its_wire_number walks all twenty and \
             checks the wire number both ways; a mis-mapped 316 and a mis-mapped 400 were caught \
             as mutants only after that test existed",
        )),
        Claim::new(
            "opennap.fields.single_space",
            "data fields are separated by a single space and an empty field is preserved rather \
             than collapsed",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "the same page: 'each field is separated by a single space character (ASCII 32 or \
             0x20 hex)'",
        ))
        .with(Evidence::probe(
            "a_doubled_space_produces_an_empty_field_rather_than_being_normalised; the \
             split_whitespace mutant is caught",
        )),
        Claim::new(
            "opennap.login.sequence",
            "the client sends 0x02 and the server answers 0x03 on success or 0x00 with a textual \
             reason on failure",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "the page's index: 0x02 'Registered Login Request', 0x03 'Login Acknowledge', 0x00 \
             'Logout/Error Message From Server'",
        ))
        .with(Evidence::probe(
            "a_login_sequence_is_version_then_login_then_acknowledge drives LoginState through \
             both replies; a mutant making 0x03 not register is caught",
        )),
        Claim::new(
            "opennap.login.port_in_data",
            "the login data is version, port and password hash, space separated, and the port is \
             how the server learns where to open the download connection",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "the page's login packet description: a version field, a port field and a name-hash \
             field",
        ))
        .with(Evidence::probe(
            "the_login_request_carries_the_port_so_the_server_knows_where_to_connect; the mutant \
             that drops the port is caught",
        )),
        Claim::new(
            "opennap.password_digest",
            "UNVERIFIED: the exact password-to-name-hash digest. The per-packet documentation \
             pages are gone (HTTP 410 from winmxworld.com) and no OpenNap server is reachable to \
             observe one, so this crate does NOT compute the hash - the caller supplies it, and \
             the crate only checks that the field is hex.",
            Tier::Unverified,
        ),
        Claim::new(
            "opennap.search_and_browse_bodies",
            "UNVERIFIED, not implemented: the FIELD LAYOUTS of the search (0xC8/0xC9/0xCA), \
             browse (0xD3/0xD4), download (0xCB) and chat (0x190/0x192) packet bodies. Only the \
             framing, the type numbers and the login sequence are covered.",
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
        vec!["opennap.password_digest", "opennap.search_and_browse_bodies"],
        "both gaps must stay visible as Unverified"
    );
}
