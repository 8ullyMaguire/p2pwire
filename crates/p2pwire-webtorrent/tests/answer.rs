//! The answer half of the relay: who it is to, and which offer it answers.

use p2pwire_webtorrent::{parse_message, serialise_answer, InfoHash, OfferId, PeerId, ID_LEN};

#[test]
fn an_answer_names_its_target_and_its_offer() {
    let info = InfoHash::from_bytes(&[1u8; ID_LEN]);
    let peer = PeerId::from_bytes(&[2u8; ID_LEN]);
    let to = PeerId::from_bytes(&[3u8; ID_LEN]);
    let offer = "abcdefghijklmnopqrst";

    let wire = serialise_answer(&info, &peer, &to, offer, "{\"sdp\":\"v=0\"}").expect("build");
    let msg = parse_message(&wire).expect("parse");

    assert_eq!(msg.peer_id.expect("sender").as_bytes(), &[2u8; ID_LEN]);
    // The target is its own field. Reading it from `peer_id` would answer the sender, which is
    // the one peer a relayed answer must not go back to.
    assert_eq!(msg.to_peer_id.expect("target").as_bytes(), &[3u8; ID_LEN]);
    assert_eq!(
        msg.offer_id.expect("offer id").as_bytes(),
        OfferId::from_json_str(offer).expect("valid").as_bytes()
    );
    assert!(msg.answer.is_some());
    assert_eq!(msg.action, p2pwire_webtorrent::Action::Announce);
}

#[test]
fn an_invalid_offer_id_is_refused_rather_than_zeroed() {
    let info = InfoHash::from_bytes(&[1u8; ID_LEN]);
    let peer = PeerId::from_bytes(&[2u8; ID_LEN]);
    let to = PeerId::from_bytes(&[3u8; ID_LEN]);
    // An offer id is a 20-character JSON string of raw bytes, not base32: any 20 characters
    // that fit in a byte are legal, so the length is the only rule and the builder must say so.
    assert!(serialise_answer(&info, &peer, &to, "short", "{}").is_err());
    assert!(serialise_answer(&info, &peer, &to, "abcdefghijklmnopqrstu", "{}").is_err());
    // A character above U+00FF cannot have come from a binary string and is refused even at the
    // right length: nineteen bytes and one euro sign is twenty characters.
    assert!(serialise_answer(&info, &peer, &to, "abcdefghijklmnopqrs\u{20ac}", "{}").is_err());
    // And twenty plain characters are fine, whatever they are.
    assert!(serialise_answer(&info, &peer, &to, "abcdefghijklmnopqrs0", "{}").is_ok());
}
