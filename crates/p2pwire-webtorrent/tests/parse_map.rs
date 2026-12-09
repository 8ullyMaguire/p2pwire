//! `parse_message`'s optional fields: what is absent, what is null, and what is a type error.

use p2pwire_webtorrent::{parse_message, WebtorrentError};

/// Twenty characters, which is what `chars_to_id` accepts as an id.
const ID: &str = "aaaaaaaaaaaaaaaaaaaa";

#[test]
fn an_offer_without_an_id_is_a_type_error() {
    // The offer id is what an answer addresses, so an offer that cannot be addressed is not an
    // offer: it must be refused rather than given an empty id.
    let raw = br#"{"action":"announce","offers":[{"offer":{"type":"offer"}}]}"#;
    assert!(matches!(
        parse_message(raw),
        Err(WebtorrentError::BadFieldType)
    ));
}

#[test]
fn a_missing_offer_body_is_the_json_null() {
    // The reference stringifies whatever the client sent under `offer`, including nothing, and
    // an absent body stringifies as `null` rather than as the empty string.
    let raw = format!(r#"{{"action":"announce","offers":[{{"offer_id":"{ID}"}}]}}"#);
    let m = parse_message(raw.as_bytes()).expect("parses");
    assert_eq!(m.offers.len(), 1);
    assert_eq!(m.offers[0].offer, "null");
}

#[test]
fn a_negative_numwant_is_absent_rather_than_huge() {
    // `numwant` is an unsigned count. A negative value is not a very large count, it is not a
    // count at all, and the field is optional so it is simply absent.
    let raw = br#"{"action":"announce","numwant":-1}"#;
    let m = parse_message(raw).expect("parses");
    assert_eq!(m.numwant, None);

    let raw = br#"{"action":"announce","numwant":42}"#;
    assert_eq!(parse_message(raw).unwrap().numwant, Some(42));
}

#[test]
fn the_answer_is_carried_as_the_clients_json() {
    // The answer is opaque: whatever JSON object the client sent is carried through as JSON,
    // not flattened to a string or dropped.
    let raw = br#"{"action":"announce","answer":{"sdp":"v=0","type":"answer"}}"#;
    let m = parse_message(raw).expect("parses");
    let answer = m.answer.expect("an answer");
    assert!(answer.starts_with('{'), "{answer}");
    assert!(answer.contains("\"sdp\""), "{answer}");
    assert!(answer.contains("\"type\""), "{answer}");
}

#[test]
fn an_info_hash_string_is_one_hash_and_an_array_is_many() {
    let one = format!(r#"{{"action":"scrape","info_hash":"{ID}"}}"#);
    assert_eq!(parse_message(one.as_bytes()).unwrap().info_hashes.len(), 1);
    let many = format!(r#"{{"action":"scrape","info_hash":["{ID}","{ID}"]}}"#);
    assert_eq!(parse_message(many.as_bytes()).unwrap().info_hashes.len(), 2);
    let wrong = br#"{"action":"scrape","info_hash":[1]}"#;
    assert!(matches!(
        parse_message(wrong),
        Err(WebtorrentError::BadFieldType)
    ));
}
