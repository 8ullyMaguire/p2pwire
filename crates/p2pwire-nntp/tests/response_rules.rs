//! The response side: its length limit counts the CRLF, its code is three digits, its block ends
//! at a line that is exactly one octet, and dot-stuffing is undone only at a line start.

use p2pwire_nntp::{parse_response, stuff, unstuff, NntpError, Shape};

#[test]
fn the_response_line_limit_counts_its_crlf() {
    // 510 octets plus CRLF is exactly 512 and legal; 511 plus CRLF is not.
    let mut line = b"200 ".to_vec();
    line.extend_from_slice(&vec![b'a'; 510 - 4]);
    line.extend_from_slice(b"\r\n");
    assert_eq!(line.len(), 512);
    assert!(
        parse_response(&line, Shape::SingleLine).is_ok(),
        "512 octets is legal"
    );

    let mut long = b"200 ".to_vec();
    long.extend_from_slice(&vec![b'a'; 511 - 4]);
    long.extend_from_slice(b"\r\n");
    assert_eq!(long.len(), 513);
    assert_eq!(
        parse_response(&long, Shape::SingleLine),
        Err(NntpError::ResponseLineTooLong)
    );
}

#[test]
fn a_code_is_three_digits() {
    assert_eq!(
        parse_response(b"20 closing\r\n", Shape::SingleLine),
        Err(NntpError::BadResponseCode)
    );
    assert_eq!(
        parse_response(b"2xx closing\r\n", Shape::SingleLine),
        Err(NntpError::BadResponseCode)
    );
    assert_eq!(
        parse_response(b"205 closing\r\n", Shape::SingleLine)
            .unwrap()
            .code,
        205
    );
    // Exactly two octets: there is no third digit to judge, and no code to read.
    assert_eq!(
        parse_response(b"20\r\n", Shape::SingleLine),
        Err(NntpError::BadResponseCode)
    );
}

#[test]
fn a_tab_separates_arguments_too() {
    let r = parse_response(b"220 1 <id@host> misc\t2134\r\n", Shape::SingleLine).expect("parse");
    assert_eq!(
        r.args,
        vec!["1", "<id@host>", "misc", "2134"],
        "§3.2 separates on TAB as well as space"
    );
}

#[test]
fn the_block_ends_at_a_line_that_is_one_octet() {
    let raw = b"220 0 <id> article\r\nabc\r\n.\r\n";
    let r = parse_response(raw, Shape::MultiLine).expect("parse");
    assert_eq!(
        r.block.as_deref(),
        Some(&b"abc\r\n"[..]),
        "the terminator is three octets"
    );
    assert_eq!(r.consumed, raw.len());

    // A one-octet line that is not a dot does not end the block.
    let raw = b"220 0 <id> a\r\nx\r\n.\r\n";
    let r = parse_response(raw, Shape::MultiLine).expect("parse");
    assert_eq!(r.block.as_deref(), Some(&b"x\r\n"[..]));
}

#[test]
fn dot_stuffing_is_per_line() {
    assert_eq!(
        unstuff(b"..leading\r\ninner.dot\r\n"),
        b".leading\r\ninner.dot\r\n"
    );
    assert_eq!(
        unstuff(b"a.b"),
        b"a.b",
        "a dot that does not start a line is content"
    );
    assert_eq!(stuff(b".leading\r\n"), b"..leading\r\n");
    assert_eq!(stuff(b"inner.dot\r\n"), b"inner.dot\r\n");

    // Round trip through a block.
    let body = b"..already\r\n.\r\nnot a terminator\r\n";
    let stuffed = stuff(body);
    assert_eq!(unstuff(&stuffed), body.to_vec());
}
