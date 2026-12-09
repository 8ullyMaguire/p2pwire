//! The `ed2k://` parser's edges, from the mutants that survived the inline tests.

use p2pwire_ed2k::link::{parse, Ed2kLink};

const HASH: &str = "31D6CFE0D16AE931B73C59D7E0C089C0"; // MD4 of the empty string

#[test]
fn a_truncated_percent_escape_is_left_literal_rather_than_sliced() {
    // `i + 2 < len` guards the three-byte window. With `<=`, a name ending in `%4`
    // makes the slice `[i+1..i+3]` run one byte past the end.
    let link = format!("ed2k://|file|a%4|1|{HASH}|/");
    match parse(&link).expect("parses") {
        Ed2kLink::File { name, .. } => assert_eq!(name, "a%4", "a partial escape stays as written"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_complete_percent_escape_is_decoded() {
    let link = format!("ed2k://|file|a%20b|1|{HASH}|/");
    match parse(&link).expect("parses") {
        Ed2kLink::File { name, .. } => assert_eq!(name, "a b"),
        other => panic!("{other:?}"),
    }
}
