//! What an announce puts on the wire when it carries offers.
//!
//! An offer is a WebRTC description the tracker relays verbatim, keyed by a twenty-byte offer_id.
//! Dropping the id still produces valid JSON that still announces — the tracker simply has nothing
//! to answer to — so only the field itself is the witness.

use p2pwire_webtorrent::{serialise_announce, InfoHash, Offer, OfferId, PeerId};
use serde_json::Value;

fn id(byte: u8) -> [u8; 20] {
    [byte; 20]
}

#[test]
fn an_offer_carries_its_id_back_out() {
    let offer = Offer {
        offer_id: OfferId::from_bytes(&id(0x01)),
        offer: r#"{"type":"offer","sdp":"v=0"}"#.into(),
    };
    let raw = serialise_announce(
        &InfoHash::from_bytes(&id(0x10)),
        &PeerId::from_bytes(&id(0x20)),
        &[offer],
        Some(50),
        Some(0),
        Some("started"),
    )
    .expect("serialise");
    let v: Value = serde_json::from_slice(&raw).expect("json");
    let o = &v["offers"][0];
    assert_eq!(
        o["offer_id"],
        Value::String(OfferId::from_bytes(&id(0x01)).to_json_string()),
        "the tracker needs the id to answer"
    );
    assert_eq!(o["offer"]["type"], "offer", "the offer is relayed verbatim");
    assert_eq!(v["action"], "announce");
    assert_eq!(v["numwant"], 50);
    assert_eq!(v["left"], 0);
    assert_eq!(v["event"], "started");
}
