//! What this crate claims about NNTP, and what proves each claim.
//!
//! The normative artefact is RFC 3977, fetched in full (7,003 lines) from
//! <https://www.rfc-editor.org/rfc/rfc3977.txt>. Nothing here is Measured against a live server:
//! there is no NNTP server on this host, so every claim is Derived from the RFC text. A claim I
//! cannot point at a section for is written UNVERIFIED instead of guessed.

use p2pwire_core::evidence::{Claim, Evidence, Tier};

#[test]
fn nntp_claims_are_backed_by_rfc_3977() {
    let claims = vec![
        Claim::new(
            "nntp.command_framing",
            "a command is a keyword, optional space-separated arguments and a CRLF terminator",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "RFC 3977 3.1: 'Commands in NNTP MUST consist of a keyword, which MAY be followed by \
             one or more arguments. A CRLF pair MUST terminate all commands.'",
        ))
        .with(Evidence::probe(
            "a_command_is_the_keyword_then_arguments_then_crlf pins QUIT, GROUP and ARTICLE",
        )),
        Claim::new(
            "nntp.two_distinct_length_limits",
            "the command line is at most 512 octets INCLUDING CRLF, and the arguments at most 497",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "3.1: 'Command lines MUST NOT exceed 512 octets, which includes the terminating CRLF \
             pair. The arguments MUST NOT exceed 497 octets.'",
        ))
        .with(Evidence::probe(
            "a_command_line_above_512_octets_including_crlf_is_refused reaches BOTH ceilings at \
             once - keyword(12) + space + args(497) + CRLF == 512 - then adds one keyword octet to \
             trip the line limit alone. arguments_above_497_octets_are_refused covers the other \
             limit in isolation. Dropping either cap is caught",
        )),
        Claim::new(
            "nntp.keyword_case",
            "keywords are case insensitive; the client transmits them verbatim",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "3.1: 'Keywords are case insensitive; the case of keywords for commands MUST be \
             ignored by the server.'",
        ))
        .with(Evidence::probe(
            "keywords_are_case_insensitive_but_the_round_trip_preserves_what_was_given: quit and \
             QuIt both frame, neither is rewritten",
        )),
        Claim::new(
            "nntp.response_codes",
            "a response begins with three digits, classified by the first",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "3.2: 1xx informative, 2xx ok, 3xx send the rest, 4xx failed, 5xx unknown or \
             unavailable",
        ))
        .with(Evidence::probe(
            "the_response_code_categories_are_classified_by_first_digit; narrowing is_failure to \
             5xx only is caught",
        )),
        Claim::new(
            "nntp.three_digit_check_is_not_redundant",
            "the code check must be digits, not merely a number that parses",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "3.2: 'Each response MUST begin with a three-digit status indicator.'",
        ))
        .with(Evidence::probe(
            "a_plus_signed_code_is_refused_even_though_u16_can_parse_it: Rust's u16 parser accepts \
             a leading '+', so the digit check earns its place",
        )),
        Claim::new(
            "nntp.single_space_arguments",
            "arguments are separated by a single space and a string argument may not contain \
             space, TAB, CR or LF",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "3.2: 'Arguments MUST be separated from the numeric status indicator and from each \
             other by a single space' and string arguments 'MUST NOT contain TAB, LF, CR, or \
             space'",
        ))
        .with(Evidence::probe(
            "an_argument_containing_a_space_tab_or_control_octet_is_refused and \
             a_nul_octet_inside_an_argument_is_refused; dropping the octet rule is caught",
        )),
        Claim::new(
            "nntp.bare_nul_refused",
            "NUL is refused in an argument even though 3.1 does not name it",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "3.1 lists space and TAB as separators and 3.2 forbids TAB, LF and CR in arguments; \
             NUL is not named, and is refused here because it terminates a C string on any \
             implementation along the path",
        ))
        .with(Evidence::probe(
            "a_nul_octet_inside_an_argument_is_refused; the mutant that admits NUL is caught. This \
             is a deliberate narrowing beyond the RFC, recorded as such rather than passed off as \
             a quotation",
        )),
        Claim::new(
            "nntp.multiline_termination",
            "a non-empty block ends with CRLF . CRLF and an empty one with . CRLF alone",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "3.1.1 rule 4: 'unless it is empty, a multi-line block is always terminated with the \
             five octets CRLF . CRLF'",
        ))
        .with(Evidence::probe(
            "an_empty_multiline_block_is_the_terminator_alone and \
             a_block_whose_last_line_is_empty_keeps_that_line are the two sides of that sentence; \
             a terminator that only ends an empty block is caught",
        )),
        Claim::new(
            "nntp.dot_stuffing",
            "a line beginning with the termination octet is stuffed on write and unstuffed on read, \
             including a line that is exactly a dot",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "3.1.1 rule 3: 'If any line of the data block begins with the termination octet, that \
             line MUST be dot-stuffed'; rule 5 requires the recipient to undo it",
        ))
        .with(Evidence::probe(
            "dot_stuffing_is_undone_on_read_and_applied_on_write covers stuff, unstuff, the interior \
             dot and the exactly-a-dot line. Making either a no-op, and leaving the line-start flag \
             set after unstuffing, are all caught",
        )),
        Claim::new(
            "nntp.block_forbidden_octets",
            "a block may not contain NUL, a bare LF or a bare CR",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "3.1.1 rule 1: 'Apart from those line endings, the stream MUST NOT include the octets \
             NUL, LF, or CR.'",
        ))
        .with(Evidence::probe(
            "a_nul_lf_or_bare_cr_inside_a_block_is_refused, all three octets; allowing a bare LF or \
             a bare CR is caught separately",
        )),
        Claim::new(
            "nntp.unterminated_block",
            "a block that never reaches its terminator is an error, never a partial body",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "3.1.1 rule 4 makes the termination line mandatory, and it is the only length signal a \
             multi-line response carries",
        ))
        .with(Evidence::probe(
            "an_unterminated_block_is_an_error_not_a_partial_body",
        )),
        Claim::new(
            "nntp.shape_is_the_callers",
            "the parser is told whether a response is single-line or multi-line instead of \
             inferring it",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "3.2: 'for historical reasons, the 211 response code is an exception to this in that \
             the response may be single-line or multi-line depending on the command (GROUP or \
             LISTGROUP)'",
        ))
        .with(Evidence::probe(
            "a_211_response_may_be_either_shape_and_the_parser_does_not_assume. The first version \
             of this crate DID infer the shape and failed: a LISTGROUP block whose first line is a \
             bare article number is byte-identical to a pipelined response, so the lookahead \
             returned the wrong answer. The Shape parameter is the fix",
        )),
        Claim::new(
            "nntp.pipelining_extent",
            "a parsed response reports how many octets it occupied, so pipelined responses can be \
             read back to back",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "3.5 defines pipelining: several commands sent before the responses are read",
        ))
        .with(Evidence::probe(
            "pipelined_responses_are_parsed_back_to_back_without_lookahead_guessing and \
             a_single_line_response_does_not_claim_the_rest_of_the_buffer; reporting the whole \
             buffer is caught on both shapes",
        )),
        Claim::new(
            "nntp.numeric_arguments",
            "numeric arguments are base 10 and may carry leading zeros",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "3.2: 'All numeric arguments MUST be in base 10 (decimal) format and MAY have leading \
             zeros.'",
        ))
        .with(Evidence::probe(
            "numeric_arguments_may_carry_leading_zeros_and_stay_base_ten pins 0001234 as 1234",
        )),
        Claim::new(
            "nntp.what_is_not_here",
            "UNVERIFIED, not implemented: the article format itself (RFC 5536/5537), \
             authentication (RFC 4643), streaming (RFC 4644), compression (RFC 8054), the OVER \
             field list beyond splitting on TAB, and any live session with a real server - there \
             is no NNTP server on this host, so nothing here is Measured.",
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
    assert_eq!(unverified, vec!["nntp.what_is_not_here"]);
}
