//! The WebTorrent WebSocket tracker protocol.
//!
//! WebTorrent's distinguishing idea is that the *file transfer* runs over WebRTC data channels, so
//! there is no peer wire protocol for a browser to speak - the browser is a full BitTorrent peer
//! through a DataChannel. What is left to specify is how two browsers find each other: a
//! **WebSocket tracker** that relays WebRTC offers and answers.
//!
//! # The messages
//!
//! Every message is a JSON object with an `action` of `"announce"` or `"scrape"`.
//!
//! ```json
//! {"action":"announce","info_hash":"…20 chars…","peer_id":"…20 chars…",
//!  "offers":[{"offer":{…} ,"offer_id":"…"}],"numwant":10,"left":0,"event":"started"}
//! ```
//!
//! An *offer* and an *answer* are relayed: the tracker sends a peer the offer it must answer, and
//! the answer comes back tagged with `to_peer_id` and `offer_id` so the tracker can route it.
//!
//! # The trap
//!
//! `info_hash` and `peer_id` are **20-character strings of raw bytes**, not hex. The server says so
//! directly: `if (typeof params.info_hash !== 'string' || params.info_hash.length !== 20) throw
//! new Error('invalid info_hash')` — a *length* check on the string. Forty hex characters would be
//! rejected as too long; 20 hex characters would be accepted and silently name the wrong torrent.
//! The same holds for `peer_id` and `to_peer_id`, and for `offer_id`, which is raw bytes too
//! (`hex2bin(offerId)` on the way out, `bin2hex(data.offer_id)` on the way in).
//!
//! # Responses use different keys
//!
//! The client reads `data['tracker id']`, `data['min interval']` and `data.interval` — keys with
//! spaces in them, distinct from the request's `trackerid`/`interval`. A crate that echoed the
//! request's spelling back would be ignored by every client.
//!
//! # Not implemented
//!
//! WebRTC itself (`RTCPeerConnection`, SDP, ICE), the HTTP and UDP tracker variants, and the swarm
//! policy (peer selection, expiry).
//!
//! Sources: `lib/client/websocket-tracker.js`, `lib/server/parse-websocket.js` and
//! `lib/common.js` in <https://github.com/webtorrent/bittorrent-tracker>, the reference
//! implementation named by the WebTorrent project.

use p2pwire_webtorrent::{
    parse_message, serialise_announce, serialise_scrape, Action, InfoHash, PeerId, WebtorrentError,
};

const INFO_HASH_BYTES: [u8; 20] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0x01, 0x23, 0x45, 0x67,
];

#[test]
fn an_info_hash_is_twenty_bytes_of_string_not_forty_hex_characters() {
    // parse-websocket.js: `params.info_hash.length !== 20` -> throw 'invalid info_hash', then
    // `bin2hex(params.info_hash)`. The check is on the JS string's LENGTH, so the value carries one
    // character per byte.
    let ih = InfoHash::from_bytes(&INFO_HASH_BYTES);
    let json = serialise_announce(
        &ih,
        &PeerId::from_bytes(&[0xAAu8; 20]),
        &[],
        None,
        None,
        None,
    )
    .unwrap();

    // The serialised info_hash is a 20-CHARACTER JSON string. Counting bytes would be wrong: a
    // byte of 0xAB becomes the character U+00AB, which is two UTF-8 bytes but one character - and
    // one UTF-16 code unit, which is what `params.info_hash.length !== 20` measures in JavaScript.
    let parsed: serde_json::Value = serde_json::from_slice(&json).unwrap();
    let s = parsed["info_hash"].as_str().unwrap();
    assert_eq!(s.chars().count(), 20, "20 characters, one per byte");
    let round: Vec<u8> = s.chars().map(|c| c as u32 as u8).collect();
    assert_eq!(round, INFO_HASH_BYTES, "each character carries one byte");
    assert!(
        s.len() > 20,
        "and the UTF-8 form is longer, which is why the length check must count characters"
    );

    // Forty hex characters would be refused: too long.
    assert!(InfoHash::from_json_str("0123456789abcdef0123456789abcdef01234567").is_err());
    // And so would 20 hex characters, which would silently name a different torrent.
    assert_eq!(
        InfoHash::from_json_str("0123456789abcdef0123").unwrap().as_bytes(),
        b"0123456789abcdef0123",
        "twenty hex characters are a legal 20-byte info hash - they just name something else. \
         That is why a crate must take bytes and never hex"
    );
}

#[test]
fn an_announce_serialises_the_actions_fields() {
    let json = serialise_announce(
        &InfoHash::from_bytes(&INFO_HASH_BYTES),
        &PeerId::from_bytes(&[0xBBu8; 20]),
        &[],
        Some(3),
        Some(1024),
        Some("started"),
    )
    .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&json).unwrap();

    assert_eq!(v["action"], "announce");
    assert_eq!(v["numwant"], 3);
    assert_eq!(v["left"], 1024);
    assert_eq!(v["event"], "started");
    assert_eq!(v["peer_id"].as_str().unwrap().chars().count(), 20);

    // `event` is omitted when there is none - the tracker treats a missing event as a plain
    // periodic announce, and sending `null` is not the same thing to every parser.
    let json = serialise_announce(
        &InfoHash::from_bytes(&INFO_HASH_BYTES),
        &PeerId::from_bytes(&[0xBBu8; 20]),
        &[],
        None,
        None,
        None,
    )
    .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&json).unwrap();
    assert!(v.get("event").is_none());
    assert!(v.get("numwant").is_none());
}

#[test]
fn an_answer_carries_to_peer_id_and_offer_id() {
    // The relay: the tracker sends a peer `{offer, offer_id, peer_id}`, the peer answers with
    // `{answer, to_peer_id, offer_id}` so the tracker can route back to the offerer.
    let json = serialise_announce(
        &InfoHash::from_bytes(&INFO_HASH_BYTES),
        &PeerId::from_bytes(&[0xBBu8; 20]),
        &[],
        None,
        None,
        None,
    )
    .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&json).unwrap();
    // Without an answer there is no to_peer_id.
    assert!(v.get("to_peer_id").is_none());

    // With an answer, both are present and both are 20 raw bytes.
    let with_answer = p2pwire_webtorrent::serialise_answer(
        &InfoHash::from_bytes(&INFO_HASH_BYTES),
        &PeerId::from_bytes(&[0xBBu8; 20]),
        &PeerId::from_bytes(&[0xCCu8; 20]),
        "offer-id-bytes-her! ",
        r#"{"type":"answer","sdp":"…"}"#,
    )
    .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&with_answer).unwrap();
    assert_eq!(v["to_peer_id"].as_str().unwrap().chars().count(), 20);
    assert_eq!(v["offer_id"].as_str().unwrap().chars().count(), 20);
    assert_eq!(v["answer"]["type"], "answer");
}

#[test]
fn a_scrape_takes_a_list_but_an_announce_takes_one() {
    // parse-websocket.js: for scrape, `if (typeof params.info_hash === 'string') params.info_hash =
    // [params.info_hash]` - a bare string is accepted and wrapped. An announce has a single hash.
    let json = serialise_scrape(&[InfoHash::from_bytes(&INFO_HASH_BYTES)]).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&json).unwrap();
    assert_eq!(v["action"], "scrape");
    assert!(v["info_hash"].is_array());
    assert_eq!(v["info_hash"][0].as_str().unwrap().chars().count(), 20);
}

#[test]
fn a_character_above_a_byte_cannot_name_an_info_hash() {
    // A JSON string can carry any Unicode scalar; a binary string cannot. `é` (U+00E9) fits in a
    // byte, but a currency sign or an emoji does not - so a value containing one did not come from
    // a 20-byte id and must be refused rather than have its low byte taken silently.
    assert!(InfoHash::from_json_str("₩₩₩₩₩₩₩₩₩₩₩₩₩₩₩₩₩₩₩₩").is_err());
    // Exactly 20 characters, but one of them is two bytes in UTF-8: still refused.
    assert_eq!(
        InfoHash::from_json_str("aaaaaaaaaaaaaaaaaa₩"),
        Err(WebtorrentError::BadFieldLength)
    );
    // A character that does fit a byte is fine, and round-trips to that byte.
    let ih = InfoHash::from_json_str("éééééééééééééééééééé").unwrap();
    assert_eq!(ih.as_bytes(), &[0xE9u8; 20]);
}

#[test]
fn an_announce_without_offers_omits_the_field() {
    // My own survivor: emitting `"offers":[]` looks harmless but is not - the server derives
    // numwant from the offers' length and a peer that sees an empty list has asked for nothing.
    let json = serialise_announce(
        &InfoHash::from_bytes(&INFO_HASH_BYTES),
        &PeerId::from_bytes(&[0xBBu8; 20]),
        &[],
        None,
        None,
        None,
    )
    .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&json).unwrap();
    assert!(v.get("offers").is_none(), "no offers means no offers field");
}

#[test]
fn an_unknown_action_is_refused_rather_than_ignored() {
    // `else { throw new Error('invalid action in WS request: ' + params.action) }`. A tracker that
    // ignored an unknown action would leave the client waiting for a response that never comes.
    assert_eq!(
        parse_message(br#"{"action":"frobnicate"}"#),
        Err(WebtorrentError::UnknownAction)
    );
    // A message with no action at all.
    assert_eq!(
        parse_message(br#"{"info_hash":"aaaaaaaaaaaaaaaaaaaa"}"#),
        Err(WebtorrentError::UnknownAction)
    );
    // Malformed JSON is its own error, not an unknown action.
    assert_eq!(parse_message(b"not json"), Err(WebtorrentError::BadJson));
}

#[test]
fn an_announce_with_a_hex_info_hash_is_refused_at_parse_time() {
    // The length check happens before hex decoding, and there is no hex decoding at all: the field
    // is used as bytes. A 40-character value is refused for being too long.
    let hex40 = format!(
        r#"{{"action":"announce","info_hash":"{}","peer_id":"{}"}}"#,
        "0123456789abcdef0123456789abcdef01234567", "aaaaaaaaaaaaaaaaaaaa"
    );
    assert_eq!(
        parse_message(hex40.as_bytes()),
        Err(WebtorrentError::BadFieldLength)
    );

    // A 19-character value is refused for being too short.
    let short = br#"{"action":"announce","info_hash":"aaaaaaaaaaaaaaaaaaa","peer_id":"aaaaaaaaaaaaaaaaaaaa"}"#;
    assert_eq!(parse_message(short), Err(WebtorrentError::BadFieldLength));

    // Twenty is accepted.
    let ok = br#"{"action":"announce","info_hash":"aaaaaaaaaaaaaaaaaaaa","peer_id":"aaaaaaaaaaaaaaaaaaaa"}"#;
    let msg = parse_message(ok).unwrap();
    assert_eq!(msg.action, Action::Announce);
    assert_eq!(msg.info_hashes[0].as_bytes(), b"aaaaaaaaaaaaaaaaaaaa");
}

#[test]
fn the_response_keys_are_not_the_request_keys() {
    // The client reads `data['tracker id']` and `data['min interval']` - with spaces - while the
    // request sends `trackerid`. A crate that produced `{"trackerid":…}` in a response would be
    // silently ignored.
    let resp = p2pwire_webtorrent::build_announce_response(
        &INFO_HASH_BYTES,
        1800,
        Some("my-tracker-id"),
        42,
        7,
        &[],
    );
    let v: serde_json::Value = serde_json::from_slice(&resp).unwrap();
    assert_eq!(v["interval"], 1800);
    assert_eq!(v["tracker id"], "my-tracker-id");
    assert_eq!(v["complete"], 42);
    assert_eq!(v["incomplete"], 7);
    assert!(v.get("trackerid").is_none(), "the response key has a space");
    assert_eq!(v["info_hash"].as_str().unwrap().chars().count(), 20);
    // compact is -1: the websocket protocol sends full peer objects, never a compact blob.
    assert_eq!(v["compact"], -1);
}

#[test]
fn an_offer_is_relayed_with_its_offer_id_and_the_offerers_peer_id() {
    // The response to an announce that carried offers is one message per offer:
    // `{offer, offer_id, peer_id}` - the offerer's peer_id, so the answerer knows who to answer.
    let resp = p2pwire_webtorrent::build_offer_relay(
        &[0x11u8; 20],
        "offer-id-bytes-her! ",
        r#"{"type":"offer","sdp":"…"}"#,
    );
    let v: serde_json::Value = serde_json::from_slice(&resp).unwrap();
    assert_eq!(v["peer_id"].as_str().unwrap().chars().count(), 20);
    assert_eq!(v["offer_id"].as_str().unwrap().chars().count(), 20);
    assert_eq!(v["offer"]["type"], "offer");
    // No `action` on a relayed offer: the tracker pushes it, the client does not ask for it.
    assert!(v.get("action").is_none());
}
