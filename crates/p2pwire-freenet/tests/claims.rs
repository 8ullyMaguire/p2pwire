//! What this crate claims about Freenet's FCPv2, and what proves each claim.
//!
//! Two sources: the FCPv2 wiki page for the syntax, and hyphanet/fred's own
//! `FCPMessage.create()` for the message names - the dispatcher a node actually runs, so a name
//! that is absent from it is a name a node silently drops.

use p2pwire_core::evidence::{Claim, Evidence, Tier};

#[test]
fn freenet_claims_are_backed_by_the_wiki_or_the_fred_dispatcher() {
    let claims = vec![
        Claim::new(
            "freenet.fcpv2.message_shape",
            "a message is a name line, then Key=Value fields, then EndMessage, or a length field \
             plus a Data line with the payload following",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "github.com/hyphanet/wiki/wiki/FCPv2, 'Basic Protocol Syntax': the two-column \
             example showing EndMessage without a payload and Data with one",
        ))
        .with(Evidence::probe(
            "a_message_without_a_payload_ends_at_endmessage and \
             a_message_with_a_payload_ends_at_a_data_line_and_then_raw_bytes assert the exact \
             bytes",
        )),
        Claim::new(
            "freenet.fcpv2.fields_case_sensitive",
            "field keys are case-sensitive, so `identity` does not match `Identity`",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "FCPv2: the keys of the key-value pairs are case-sensitive, so identity is not \\
             the same field as Identity.",
        ))
        .with(Evidence::probe(
            "a_field_key_is_case_sensitive; the eq_ignore_ascii_case mutant is caught",
        )),
        Claim::new(
            "freenet.fcpv2.value_may_contain_equals",
            "a field is split on the FIRST '=', so a URI value may contain '='",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "FCPv2 field syntax: `Field1=Value1` with the value being everything after the first \
             separator",
        ))
        .with(Evidence::probe(
            "a_field_value_may_contain_an_equals_sign uses CHK@abc==; the rsplit_once mutant is \
             caught and produces the field key \"Identifier=a\"",
        )),
        Claim::new(
            "freenet.fcpv2.payload_is_length_delimited",
            "a payload is read by its DataLength field, not by scanning for a line, so it may \
             contain LF, CR, Data and EndMessage",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "FCPv2: 'the message will include a field [...] specifying the length of payload in \
             bytes', and ends with Data rather than EndMessage",
        ))
        .with(Evidence::probe(
            "a_payload_containing_endmessage_and_newlines_survives_round_trip inserts the \
             terminators inside the payload; payload ignores its length and consumed omits the \
             payload are both caught mutants",
        )),
        Claim::new(
            "freenet.fcpv2.per_chunk_length_field",
            "a streamed transfer names its length field File.N.DataLength, and the encoder must \
             write that name rather than a bare DataLength",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "FCPv2: 'a field (often called DataLength, or File.N.DataLength)'",
        ))
        .with(Evidence::probe(
            "a_node_can_stream_a_file_in_chunks_with_file_n_data_length asserts exactly one \
             occurrence of DataLength; the mutant writing a bare DataLength is caught",
        )),
        Claim::new(
            "freenet.fcpv2.blank_lines_ignored",
            "blank lines between messages are ignored and do not terminate a message",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "FCPv2: 'Blank lines between messages are ignored.'",
        ))
        .with(Evidence::probe(
            "blank_lines_between_messages_are_ignored; the mutant that stops skipping leading \
             blanks is caught",
        )),
        Claim::new(
            "freenet.fcpv2.line_endings",
            "LF and CRLF are both accepted, the CR is stripped from values, and a mixture is \
             refused",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "FCPv2: 'Lines can be terminated with LF or CRLF, but not a mixture of both.'",
        ))
        .with(Evidence::probe(
            "a_crlf_message_is_accepted and a_mixed_lf_and_crlf_stream_is_refused; both the \
             mixed-ending and the CR-stripping mutants are caught",
        )),
        Claim::new(
            "freenet.fcpv2.message_names",
            "the message names this crate models are the ones fred dispatches on",
            Tier::Measured,
        )
        .with(Evidence::probe(
            "the lists were extracted from FCPMessage.create() in hyphanet/fred \
             src/freenet/clients/fcp/FCPMessage.java by grepping the string literals, and \
             the_message_names_are_the_ones_fred_dispatches_on asserts sixteen client names and \
             five node names",
        )),
        Claim::new(
            "freenet.fcpv2.priority_classes",
            "ReturnType none defaults to priority 5, disk to 4, direct to 2",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "FCPv2's priority table: 'ReturnType none default priority 5, disk 4, direct 2'",
        ))
        .with(Evidence::probe(
            "the_return_types_are_the_three_the_spec_names_and_their_priorities; the disk-priority \
             mutant is caught",
        )),
        Claim::new(
            "freenet.fcpv2.client_hello",
            "ClientHello names the client and announces ExpectedVersion 2.0, which is the FCP \
             protocol version and not the client's own",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "FCPv2's Access section: 'Start by sending FCPv2/ClientHello', and the ClientHello \
             page's ExpectedVersion field",
        ))
        .with(Evidence::probe(
            "a_client_hello_names_the_client_and_the_protocol_version; the mutant that puts the \
             client version in ExpectedVersion is caught",
        )),
        Claim::new(
            "freenet.fcpv2.what_is_not_here",
            "UNVERIFIED, not implemented: CHK/SSK/USK key encoding and verification, the \
             ClientPut body fields, metadata and splitfiles, and any live exchange with a \
             running node - no Freenet node is running on this host, so nothing here is \
             Measured against one.",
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
        vec!["freenet.fcpv2.what_is_not_here"],
        "the gap list must stay visible"
    );
}
