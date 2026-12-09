//! The two §10.3 cases with no test: `nodes6`'s 34-byte unit, and the two fields 9 and 10
//! that a swap would leave indistinguishable unless both are set at once.

use p2pwire_ed3k::kadmsg::{KadAnswer, KadRequest, Kind, Query};
use p2pwire_ed3k::messages::HelloError;

const TARGET: [u8; 16] = [0u8; 16];

#[test]
fn answer_nodes6_is_thirty_four_bytes_per_node() {
    // §5.4: an IPv6 compact node is node_id(16) ‖ endpoint(18) = 34.
    let mut a = KadAnswer::default();
    a.nodes6 = vec![0u8; 33];
    assert_eq!(
        KadAnswer::decode(&a.encode()),
        Err(HelloError::BadEndpoint { len: 33, want: 34 })
    );
    // 44 bytes is two whole IPv4 nodes but NOT a whole IPv6 one, so the units differ.
    a.nodes6 = vec![0u8; 44];
    assert_eq!(
        KadAnswer::decode(&a.encode()),
        Err(HelloError::BadEndpoint { len: 44, want: 34 }),
        "44 is not a multiple of 34"
    );
    a.nodes6 = vec![0u8; 68];
    assert_eq!(KadAnswer::decode(&a.encode()).unwrap().nodes6.len(), 68, "two nodes");
}

#[test]
fn min_duration_is_field_nine_and_min_bitrate_is_field_ten() {
    // §10.3 gives `uint32 min_duration = 9` and `uint32 min_bitrate = 10`. Setting both to
    // different values is the only way to tell them apart after a swap.
    let mut q = Query::default();
    q.min_duration = 90;
    q.min_bitrate = 320;
    let r = KadRequest {
        target: TARGET.to_vec(),
        kind: Kind::Keyword,
        search: Some(q),
        ..KadRequest::default()
    };
    let body = r.encode();
    // Field 9 as a varint is key 0x48, field 10 is 0x50.
    assert!(body.windows(2).any(|w| w == [0x48, 90]), "min_duration at field 9");
    assert!(
        body.windows(3).any(|w| w == [0x50, 0xc0, 0x02]),
        "min_bitrate 320 at field 10, varint c0 02"
    );

    let back = KadRequest::decode(&body).expect("round-trip");
    let q = back.search.expect("has a search");
    assert_eq!(q.min_duration, 90, "field 9 is duration");
    assert_eq!(q.min_bitrate, 320, "field 10 is bitrate");
}
