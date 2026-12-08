//! Every claim this crate makes, with what proves it.
//!
//! The rule: a `Measured` or `Derived` claim names the artifact that proves it, and a
//! claim with nothing behind it is written `Unverified` and cites nothing — so the
//! module list cannot imply more than the tests show.

use p2pwire_core::{Claim, Evidence, Tier};

#[test]
fn every_claim_carries_its_evidence() {
    let claims = [
        Claim::new(
            "dc.nmdc.framing",
            "commands are `$Name arg...|`, arguments split on single spaces",
            Tier::Derived,
        )
        .with(Evidence::probe("ncdc src/proto.c and the NMDC page on the DC++ wiki"))
        .with(Evidence::probe("tests/nmdc_codec.rs::a_simple_command_round_trips"))
        .with(Evidence::probe("tests/nmdc_codec.rs::several_commands_in_one_buffer_parse_in_order")),
        Claim::new(
            "dc.nmdc.space_escape",
            "a literal space in an argument is `$`, and unescaping must happen AFTER splitting",
            Tier::Derived,
        )
        .with(Evidence::probe("ncdc src/proto.c: adc_unescape(nmdc=true) maps `$\\ ` to a space"))
        .with(Evidence::probe("tests/nmdc_codec.rs::a_space_in_an_argument_is_escaped_and_survives_the_round_trip"))
        .with(Evidence::probe("mutation: 'unescape before split' is CAUGHT")),
        Claim::new(
            "dc.nmdc.no_pipe_escape",
            "NMDC has no escape for `|`, so an argument containing one is unrepresentable and this codec refuses it rather than truncating",
            Tier::Derived,
        )
        .with(Evidence::probe("tests/nmdc_codec.rs::a_pipe_in_an_argument_is_refused_rather_than_truncating")),
        Claim::new(
            "dc.lock2key.algorithm",
            "key[0] = lock[0]^lock[len-1]^lock[len-2]^5, key[n] = lock[n]^lock[n-1], then a nibble swap, computed from the ORIGINAL lock",
            Tier::Measured,
        )
        .with(Evidence::probe("ncdc src/proto.c nmdc_lock2key, transcribed verbatim to C and compiled"))
        .with(Evidence::probe("tests/against_ncdc.rs: 8 locks, expected values printed by that C program"))
        .with(Evidence::probe("dcfury nmdc.py implements the same algorithm byte-identically")),
        Claim::new(
            "dc.lock2key.is_bytes",
            "the key is a byte string, not text: most key bytes are above 0x80 and a String would UTF-8 encode them",
            Tier::Measured,
        )
        .with(Evidence::probe("tests/against_ncdc.rs::every_ncdc_lock_produces_ncdcs_key failed with a String and passed with Vec<u8>")),
        Claim::new(
            "dc.lock2key.escaping",
            "exactly six bytes (0, 5, 36, 96, 124, 126) are escaped as /%DCNnnn%/",
            Tier::Measured,
        )
        .with(Evidence::probe("ncdc src/proto.c, the same six in dcfury nmdc.py"))
        .with(Evidence::probe("tests/against_ncdc.rs::the_escaped_bytes_are_the_six_ncdc_escapes")),
        // -- not implemented yet, stated so the module list cannot imply otherwise
        Claim::new(
            "dc.nmdc.hub_state",
            "UNVERIFIED, not implemented: the hub's user registry, share index, ban list, and the search grammar",
            Tier::Unverified,
        ),
        Claim::new(
            "dc.adc.escapes",
            "exactly three escapes (\\s, \\n, \\\\) are defined, and §3.1 requires a message containing any other to be discarded",
            Tier::Derived,
        )
        .with(Evidence::probe("ADC Protocol §3.1 and §3.2 (https://adc.sourceforge.io/ADC.html)"))
        .with(Evidence::probe("tests/adc_codec.rs::an_unknown_escape_discards_the_message"))
        .with(Evidence::probe("tests/adc_codec.rs::a_trailing_backslash_is_not_a_backslash")),
        Claim::new(
            "dc.adc.type_drives_header",
            "the routing letter decides whether my_sid, target_sid, my_cid or a feature list follows, so it must be read before parameters",
            Tier::Derived,
        )
        .with(Evidence::probe("ADC Protocol §3.2 message syntax: b/cih/de/f/u_message_header"))
        .with(Evidence::probe("tests/adc_codec.rs::a_client_message_has_no_sid"))
        .with(Evidence::probe("mutation: 'F has no sid' and 'D has no target' are both CAUGHT")),
        Claim::new(
            "dc.adc.feature_sign",
            "an F broadcast's + and - prefixes mean required and excluded, so the sign is semantic and is not flattened",
            Tier::Derived,
        )
        .with(Evidence::probe("ADC Protocol §3.3: the F type sends to clients supporting all + and no - features"))
        .with(Evidence::probe("tests/adc_codec.rs::a_feature_broadcast_collects_its_plus_and_minus_names")),
        Claim::new(
            "dc.adc.named_value_colon",
            "a named parameter's value is introduced by `:`, which is syntax and not part of the value; a bare name means no information",
            Tier::Derived,
        )
        .with(Evidence::probe("ADC Protocol §3.2 named_parameter ::= parameter_name parameter_value?"))
        .with(Evidence::probe("tests/adc_codec.rs::a_named_parameter_with_no_value_is_present_but_empty")),
        Claim::new(
            "dc.adc.positional_vs_named_undecidable",
            "positional-vs-named cannot be decided without the command schema, because a positional may begin with 2-4 uppercase characters; `fields` is the unambiguous view",
            Tier::Measured,
        )
        .with(Evidence::probe("tests/adc_codec.rs::every_parameter_is_also_available_unsplit: SUP's BASE positional is indistinguishable from a bare name"))
        .with(Evidence::probe("tests/adc_codec.rs::a_feature_broadcast_collects_its_plus_and_minus_names")),
        Claim::new(
            "dc.adc.round_trip",
            "each of the eight routing kinds round-trips through parse and encode unchanged",
            Tier::Measured,
        )
        .with(Evidence::probe("tests/adc_codec.rs::a_message_round_trips_through_encode")),
        Claim::new(
            "dc.adc.not_schema_aware",
            "UNVERIFIED: no ADC command's parameter schema is modelled, so `named` is a heuristic for commands whose positionals are not name-shaped",
            Tier::Unverified,
        ),
        Claim::new(
            "dc.transfer",
            "UNVERIFIED, not implemented: GET/SEND and $ADCGET/$ADCSND beyond their command syntax",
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
    for must in ["dc.adc.not_schema_aware", "dc.nmdc.hub_state", "dc.transfer"] {
        assert!(unverified.contains(&must), "{must} must be declared Unverified");
    }
}
