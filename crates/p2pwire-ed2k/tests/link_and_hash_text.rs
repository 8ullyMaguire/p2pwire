//! A user hash survives its hex form, and a name carrying every separator survives a link.

use p2pwire_ed2k::{parse_link, Ed2kLink, FileHash, UserHash};

const HASH_HEX: &str = "31d6cfe0d16ae931b73c59d7e0c089c0";

#[test]
fn a_hex_user_hash_round_trips() {
    // `from_hex` requires exactly 32 characters; the assertion is on a value, not on a shape,
    // so a guard that refuses every valid hash cannot pass it.
    let h = UserHash::from_hex(HASH_HEX).expect("a 32 character hash parses");
    assert_eq!(h.to_hex(), HASH_HEX);
    assert!(
        UserHash::from_hex("31d6").is_none(),
        "a short string is refused"
    );
    assert!(
        UserHash::from_hex("31d6cfe0d16ae931b73c59d7e0c089c0ff").is_none(),
        "a long one too"
    );
}

#[test]
fn a_name_with_every_separator_round_trips() {
    // `|` separates fields, `%` starts an escape and `/` would end the link, so all three are
    // percent-encoded; a backslash is encoded too because a Windows path in a name would
    // otherwise be read as one. Each is asserted on the rendered text, not only on the parse.
    let name = "a|b/c%25\\d";
    let hash = FileHash::from_hex(HASH_HEX).expect("parses");
    let link = Ed2kLink::file(name, 1234, hash).render();
    assert!(link.contains("%7C"), "a bar is escaped: {link}");
    assert!(link.contains("%2F"), "a slash is escaped: {link}");
    assert!(link.contains("%25"), "a percent is escaped: {link}");
    assert!(link.contains("%5C"), "a backslash is escaped: {link}");
    assert_eq!(parse_link(&link), Some(Ed2kLink::file(name, 1234, hash)));
}
