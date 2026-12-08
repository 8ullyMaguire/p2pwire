//! NNTP (RFC 3977) command framing, response parsing and multi-line blocks.
//!
//! NNTP carries Usenet binary file sharing: a multi-part binary post is a file split into
//! articles, each article an article-number in a newsgroup, and the client reassembles it. The
//! wire protocol is the part a reader or a transit peer must get right, so that is what this crate
//! covers.
//!
//! The rules below are all quoted from RFC 3977 with their section numbers, because several of
//! them are stated as MUSTs and a wrong one silently corrupts article bodies - the failure mode is
//! a binary download that reassembles to garbage rather than an error anyone can see.
//!
//! # The rules that are easy to get wrong
//!
//! * A command line is at most **512 octets including CRLF**, and the arguments at most **497**
//!   (3.1). Not 512 for the arguments.
//! * Response arguments are separated by a **single** space, and string arguments **MUST NOT**
//!   contain TAB, LF, CR or space (3.2). Collapsing runs of whitespace is therefore wrong: it
//!   invents an argument boundary that the protocol forbids.
//! * A **non-empty** multi-line block is terminated by the five octets CRLF `.` CRLF; an **empty**
//!   one is terminated by `.` CRLF alone, because the first CRLF of that five is the last line's
//!   own terminator (3.1.1 rule 4).
//! * Dot-stuffing applies to any line **beginning** with `.`, including a line that is exactly
//!   `.`, which becomes `..` (3.1.1 rule 3).
//! * A multi-line block may **not** contain NUL, LF or CR except as part of a CRLF pair
//!   (3.1.1 rule 1).
//! * **211 is the one exception**: it may be single-line (GROUP) or multi-line (LISTGROUP), so a
//!   parser may not decide from the code alone (3.2).

use p2pwire_nntp::{
    command, multiline_block, parse_response, parse_response_prefix, stuff, unstuff, NntpError,
    Shape,
};

#[test]
fn pipelined_responses_are_parsed_back_to_back_without_lookahead_guessing() {
    // 3.5 permits pipelining: several commands sent at once, responses read in order. A response
    // whose block's first line is a bare article number - which is exactly what LISTGROUP returns -
    // is byte-identical to a pipelined response starting with three digits, so the only correct
    // parser reports how far it got and lets the caller decide.
    let buf = b"211 100 200 g\r\n101\r\n102\r\n.\r\n200 ok\r\n";
    let (first, n) = parse_response_prefix(buf, Shape::MultiLine).unwrap();
    assert_eq!(first.code, 211);
    assert_eq!(first.block.as_deref(), Some(&b"101\r\n102\r\n"[..]));
    let (second, m) = parse_response_prefix(&buf[n..], Shape::SingleLine).unwrap();
    assert_eq!(second.code, 200);
    assert_eq!(n + m, buf.len(), "both responses consumed exactly the buffer");
}

// ---------------------------------------------------------------------------
// commands
// ---------------------------------------------------------------------------

#[test]
fn a_command_is_the_keyword_then_arguments_then_crlf() {
    // 3.1: "Commands in NNTP MUST consist of a keyword, which MAY be followed by one or more
    // arguments. A CRLF pair MUST terminate all commands."
    assert_eq!(command(b"GROUP", &[b"comp.lang.rust"]).unwrap(), b"GROUP comp.lang.rust\r\n");
    assert_eq!(command(b"QUIT", &[]).unwrap(), b"QUIT\r\n");
    assert_eq!(
        command(b"ARTICLE", &[b"1234"]).unwrap(),
        b"ARTICLE 1234\r\n"
    );
}

#[test]
fn keywords_are_case_insensitive_but_the_round_trip_preserves_what_was_given() {
    // 3.1: "Keywords are case insensitive; the case of keywords for commands MUST be ignored by
    // the server." Ignoring on the server is not the same as rewriting on the client: this crate
    // compares case-insensitively and transmits verbatim.
    assert_eq!(command(b"quit", &[]).unwrap(), b"quit\r\n");
    assert_eq!(command(b"QuIt", &[]).unwrap(), b"QuIt\r\n");
}

#[test]
fn a_command_line_above_512_octets_including_crlf_is_refused() {
    // 3.1: "Command lines MUST NOT exceed 512 octets, which includes the terminating CRLF pair."
    // So the longest legal line is 510 octets of content plus CRLF.
    // 510 content octets plus CRLF is exactly 512. The arguments stay under 497, so only the
    // LINE limit can fire here - which is the point of testing both limits separately.
    // Both limits are reachable at once: keyword(12) + space(1) + args(497) + CRLF(2) == 512,
    // with the arguments exactly at their own 497-octet ceiling. Adding one more octet to the
    // KEYWORD then trips only the line limit, which is what makes this a test of the line limit
    // rather than of the argument limit.
    let args = vec![b'x'; 497];
    let line = command(b"LISTGROUPXYZ", &[&args]).unwrap();
    assert_eq!(line.len(), 512, "497 argument octets, a 12-octet keyword, CRLF");
    assert_eq!(
        command(b"LISTGROUPXYZQ", &[&args]),
        Err(NntpError::CommandLineTooLong),
        "one more keyword octet is 513"
    );
}

#[test]
fn arguments_above_497_octets_are_refused() {
    // 3.1: "The arguments MUST NOT exceed 497 octets." That is a separate limit from the 512 line
    // limit, and with a short keyword the line limit cannot catch it.
    let ok = vec![b'a'; 497];
    assert!(command(b"X", &[&ok]).is_ok());
    let too_long = vec![b'a'; 498];
    assert_eq!(
        command(b"X", &[&too_long]),
        Err(NntpError::ArgumentTooLong)
    );
}

#[test]
fn an_argument_containing_a_space_tab_or_control_octet_is_refused() {
    // 3.1: keywords and arguments are separated by space or TAB, so an argument carrying either
    // would silently become two arguments at the far end. This is the bug that turns a
    // message-id into a truncated one.
    for bad in [&b"two words"[..], b"tab\there", b"cr\rhere", b"lf\nhere", b""] {
        assert!(
            command(b"ARTICLE", &[bad]).is_err(),
            "{:?} must be refused",
            String::from_utf8_lossy(bad)
        );
    }
}

// ---------------------------------------------------------------------------
// responses
// ---------------------------------------------------------------------------

#[test]
fn a_single_line_response_splits_code_from_arguments() {
    // 3.2: "Arguments MUST be separated from the numeric status indicator and from each other by a
    // single space." The trailing text after the last argument is commentary the client MUST NOT
    // make decisions on.
    let r = parse_response(b"211 1234 5678 comp.lang.rust\r\n", Shape::SingleLine).unwrap();
    assert_eq!(r.code, 211);
    assert_eq!(r.args, vec!["1234", "5678", "comp.lang.rust"]);
    assert!(r.block.is_none());

    let r = parse_response(b"200 hello there, reader\r\n", Shape::SingleLine).unwrap();
    assert_eq!(r.code, 200);
    assert_eq!(r.args, vec!["hello", "there,", "reader"]);
}

#[test]
fn a_three_digit_code_is_mandatory() {
    assert_eq!(parse_response(b"20 nope\r\n", Shape::SingleLine), Err(NntpError::BadResponseCode));
    assert_eq!(parse_response(b"abcd nope\r\n", Shape::SingleLine), Err(NntpError::BadResponseCode));
    assert_eq!(parse_response(b"\r\n", Shape::SingleLine), Err(NntpError::BadResponseCode));
}

#[test]
fn numeric_arguments_may_carry_leading_zeros_and_stay_base_ten() {
    // 3.2: "All numeric arguments MUST be in base 10 (decimal) format and MAY have leading
    // zeros." A parser that trims them as text or treats them as octal gets the article number
    // wrong.
    let r = parse_response(b"220 0001234 <id@host>\r\n", Shape::SingleLine).unwrap();
    assert_eq!(r.args[0], "0001234");
    assert_eq!(r.article_number(), Some(1234));
}

#[test]
fn a_multiline_response_carries_its_block_with_the_terminator_removed() {
    // 3.1.1 rule 6: the terminating line "MUST NOT be considered part of the multi-line block".
    let raw = b"224 overview\r\n1\tSubject one\r\n2\tSubject two\r\n.\r\n";
    let r = parse_response(raw, Shape::MultiLine).unwrap();
    assert_eq!(r.code, 224);
    assert_eq!(r.block.as_deref(), Some(&b"1\tSubject one\r\n2\tSubject two\r\n"[..]));
}

#[test]
fn an_empty_multiline_block_is_the_terminator_alone() {
    // 3.1.1 rule 4: "unless it is empty, a multi-line block is always terminated with the five
    // octets CRLF . CRLF". For an empty block the terminator is just `.` CRLF, because there is no
    // last line to contribute the leading CRLF. Getting this wrong makes every empty listing look
    // like a one-line block containing an empty line.
    let r = parse_response(b"215 list follows\r\n.\r\n", Shape::MultiLine).unwrap();
    assert_eq!(r.code, 215);
    assert_eq!(r.block.as_deref(), Some(&b""[..]));
}

#[test]
fn a_block_whose_last_line_is_empty_keeps_that_line() {
    // The counterpart of the rule above: a block containing one empty line is "CRLF . CRLF" after
    // the initial line, which is byte-identical to the five-octet terminator. It is NOT empty.
    let r = parse_response(b"224 x\r\n\r\n.\r\n", Shape::MultiLine).unwrap();
    assert_eq!(r.block.as_deref(), Some(&b"\r\n"[..]), "one empty line");
}

#[test]
fn dot_stuffing_is_undone_on_read_and_applied_on_write() {
    // 3.1.1 rule 3 and 5.
    assert_eq!(unstuff(b"..leading dot\r\n"), b".leading dot\r\n");
    assert_eq!(unstuff(b"plain\r\n"), b"plain\r\n");
    // A line that is exactly a dot becomes two dots on the wire.
    assert_eq!(stuff(b".\r\n"), b"..\r\n");
    assert_eq!(unstuff(b"..\r\n"), b".\r\n");
    // Only a line-INITIAL dot is stuffed; an interior one is data.
    assert_eq!(stuff(b"a.b\r\n"), b"a.b\r\n");
}

#[test]
fn an_unterminated_block_is_an_error_not_a_partial_body() {
    // A reader that returns the bytes it has and calls it a body hands the client a truncated
    // binary part with no indication. The terminator is the only length signal there is.
    assert_eq!(
        parse_response(b"224 overview\r\n1\tSubject\r\n", Shape::MultiLine),
        Err(NntpError::UnterminatedBlock)
    );
}

#[test]
fn a_nul_lf_or_bare_cr_inside_a_block_is_refused() {
    // 3.1.1 rule 1: "Apart from those line endings, the stream MUST NOT include the octets NUL, LF,
    // or CR." UUencoded and yEnc binary bodies are octet streams, so a bare LF in one means either
    // corruption or an injection attempt; either way it must not be passed through.
    assert_eq!(
        parse_response(b"222 body\r\nbad\x00nul\r\n.\r\n", Shape::MultiLine),
        Err(NntpError::BlockContainsForbiddenOctet)
    );
    assert_eq!(
        parse_response(b"222 body\r\nbad\nlf\r\n.\r\n", Shape::MultiLine),
        Err(NntpError::BlockContainsForbiddenOctet)
    );
    assert_eq!(
        parse_response(b"222 body\r\nbad\rcr\r\n.\r\n", Shape::MultiLine),
        Err(NntpError::BlockContainsForbiddenOctet)
    );
}

#[test]
fn the_response_code_categories_are_classified_by_first_digit() {
    // 3.2: 1xx informative, 2xx ok, 3xx send the rest, 4xx failed, 5xx unknown/unavailable.
    assert!(parse_response(b"100 help text\r\n.\r\n", Shape::MultiLine).unwrap().is_informative());
    assert!(parse_response(b"200 ok\r\n", Shape::SingleLine).unwrap().is_ok());
    assert!(parse_response(b"340 send the article\r\n", Shape::SingleLine).unwrap().needs_more());
    assert!(parse_response(b"440 posting not allowed\r\n", Shape::SingleLine).unwrap().is_failure());
    assert!(parse_response(b"500 unknown command\r\n", Shape::SingleLine).unwrap().is_failure());
}

#[test]
fn a_211_response_may_be_either_shape_and_the_parser_does_not_assume() {
    // 3.2: "for historical reasons, the 211 response code is an exception to this in that the
    // response may be single-line or multi-line depending on the command (GROUP or LISTGROUP)".
    let single = parse_response(b"211 100 200 comp.lang.rust\r\n", Shape::SingleLine).unwrap();
    assert_eq!(single.block, None, "GROUP's 211 has no block");

    let multi =
        parse_response(b"211 100 200 comp.lang.rust\r\n101\r\n102\r\n.\r\n", Shape::MultiLine).unwrap();
    assert_eq!(multi.block.as_deref(), Some(&b"101\r\n102\r\n"[..]));
}

#[test]
fn an_overview_line_keeps_its_tab_separated_fields() {
    // 8.3: the OVER response is article-number then the overview fields, TAB separated, and a field
    // may be empty. Splitting on any whitespace run would shift every field after an empty one -
    // which is exactly how a binary post's Subject/Message-ID/byte-count get misread.
    let raw = b"224 overview\r\n5\tSubject\t\t<mid@h>\t1234\t10\r\n.\r\n";
    let r = parse_response(raw, Shape::MultiLine).unwrap();
    let line = r.block.as_deref().unwrap();
    let fields: Vec<&[u8]> = line.split(|b| *b == b'\t').collect();
    assert_eq!(fields.len(), 6);
    assert_eq!(fields[0], b"5", "the article number is its own field");
    assert_eq!(fields[5], b"10\r\n", "the last field carries the line's CRLF");
    assert_eq!(fields[2], b"", "an empty field stays empty");
}

#[test]
fn building_a_block_produces_exactly_what_the_parser_accepts() {
    // The encode side of 3.1.1 rule 4. A client posting an article sends a block too, and an
    // encoder that forgets the leading CRLF of a non-empty terminator produces a block the far end
    // reads as one line longer than it is.
    assert_eq!(multiline_block(b"").unwrap(), b".\r\n", "empty: three octets");
    assert_eq!(
        multiline_block(b"one\r\n").unwrap(),
        b"one\r\n.\r\n",
        "non-empty: the line's own CRLF then . CRLF"
    );
    assert_eq!(
        multiline_block(b".\r\n").unwrap(),
        b"..\r\n.\r\n",
        "a dot line is stuffed"
    );
    // A forged terminator inside the body cannot terminate early, because stuffing applies to it.
    let block = multiline_block(b"a\r\n.\r\n").unwrap();
    assert_eq!(block, b"a\r\n..\r\n.\r\n");

    // And the round trip: what the encoder writes, the parser reads back as the original body.
    for body in [&b""[..], b"one\r\n", b"a\r\n.\r\n", b"x\r\ny\r\n"] {
        let block = multiline_block(body).unwrap();
        let mut raw = b"222 body follows\r\n".to_vec();
        raw.extend_from_slice(&block);
        let r = parse_response(&raw, Shape::MultiLine).unwrap();
        assert_eq!(r.block.as_deref(), Some(body), "{:?}", String::from_utf8_lossy(body));
    }

    // A body with a NUL cannot be encoded: the far end would refuse it anyway.
    assert_eq!(
        multiline_block(b"bad\x00\r\n"),
        Err(NntpError::BlockContainsForbiddenOctet)
    );
}

#[test]
fn a_nul_octet_inside_an_argument_is_refused() {
    // 3.1 does not list NUL among the forbidden argument octets, but a NUL cannot survive any C
    // implementation on the path: it terminates the string. Refusing it here is the difference
    // between a rejected command and a command silently truncated at the NUL.
    assert_eq!(
        command(b"ARTICLE", &[b"12\x0034"]),
        Err(NntpError::InvalidArgument)
    );
}

#[test]
fn a_response_initial_line_above_512_octets_is_refused() {
    // 3.1: "The initial line of the response MUST NOT exceed 512 octets, which includes the
    // response code and the terminating CRLF pair". A server sending a longer line is out of
    // spec, and accepting it means an unbounded read.
    let mut raw = b"200 ".to_vec();
    raw.extend(std::iter::repeat_n(b'x', 600));
    raw.extend_from_slice(b"\r\n");
    assert_eq!(
        parse_response(&raw, Shape::SingleLine),
        Err(NntpError::ResponseLineTooLong)
    );

    // 512 exactly is legal: "200 " (4) + 506 + CRLF (2).
    let mut ok = b"200 ".to_vec();
    ok.extend(std::iter::repeat_n(b'x', 506));
    ok.extend_from_slice(b"\r\n");
    assert_eq!(ok.len(), 512);
    assert!(parse_response(&ok, Shape::SingleLine).is_ok());
}

#[test]
fn a_plus_signed_code_is_refused_even_though_u16_can_parse_it() {
    // This is why the three-digit check is not redundant with the integer parse: Rust's u16
    // parser accepts a leading '+', so "+20" would become code 20 from a two-digit-looking line.
    // 3.2 requires "a three-digit status indicator", unambiguously digits.
    assert_eq!(
        parse_response(b"+20 nope\r\n", Shape::SingleLine),
        Err(NntpError::BadResponseCode)
    );
}

#[test]
fn a_single_line_response_does_not_claim_the_rest_of_the_buffer() {
    // With pipelining the buffer holds several responses. A parser that reports its extent as the
    // whole buffer makes the caller's next parse start at the wrong octet.
    let buf = b"200 ok\r\n340 send the article\r\n";
    let (first, n) = parse_response_prefix(buf, Shape::SingleLine).unwrap();
    assert_eq!(first.code, 200);
    assert_eq!(n, b"200 ok\r\n".len(), "stops at its own CRLF");
    let (second, m) = parse_response_prefix(&buf[n..], Shape::SingleLine).unwrap();
    assert_eq!(second.code, 340);
    assert_eq!(n + m, buf.len());
}
