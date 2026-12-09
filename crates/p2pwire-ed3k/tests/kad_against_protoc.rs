//! §10.3's `KadRequest`/`KadAnswer` against `protoc` (libprotoc 36.1).
//!
//! Oracles:
//!
//! ```text
//! KadRequest{target, want 3, kind 2, search{all,all,min_size,ext}}
//!   0a1000112233445566778899aabbccddeeff 1003 1802
//!   2214 0a03 "big" 0a05 "sleep" 18e807 3203 "mkv"
//!
//! KadAnswer{nodes4, responsible, load 42, more, results 0,4}
//!   0a16 0011..eeff 7f0000011ae1 1801 202a 4001 5202 0004
//! ```
//!
//! The `5202 0004` is packed `repeated uint32` — proto3 packs by default, and this is the
//! one place where our encoder must agree with protoc about *packing* as well as content.

use p2pwire_ed3k::kadmsg::{
    KadAnswer, KadRequest, Kind, Query, StoreResult, MAX_QUERY_TERMS, MAX_STORE_RECORDS, WANT_V4,
    WANT_V6,
};
use p2pwire_ed3k::messages::HelloError;

const TARGET: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];

fn protoc_request() -> KadRequest {
    KadRequest {
        target: TARGET.to_vec(),
        want: 3,
        kind: Kind::Keyword,
        search: Some(Query {
            all: vec!["big".to_owned(), "sleep".to_owned()],
            min_size: 1000,
            ext: "mkv".to_owned(),
            ..Query::default()
        }),
        store: None,
        level: 0,
    }
}

#[test]
fn kadrequest_matches_protoc() {
    let hex = "0a1000112233445566778899aabbccddeeff1003180222140a036269670a05736c65657018e80732036d6b76";
    assert_eq!(hex::encode(protoc_request().encode()), hex);
    assert_eq!(KadRequest::decode(&hex::decode(hex).unwrap()), Ok(protoc_request()));
}

#[test]
fn kadanswer_matches_protoc_and_packs_its_uint32s() {
    let hex = "0a1600112233445566778899aabbccddeeff7f0000011ae11801202a400152020004";
    let want = KadAnswer {
        nodes4: {
            let mut v = TARGET.to_vec();
            v.extend_from_slice(&[0x7f, 0x00, 0x00, 0x01, 0x1a, 0xe1]);
            v
        },
        responsible: true,
        load: 42,
        more: true,
        results: vec![StoreResult::Stored, StoreResult::Far],
        ..KadAnswer::default()
    };
    assert_eq!(hex::encode(want.encode()), hex, "protoc's bytes, packed results");
    assert_eq!(KadAnswer::decode(&hex::decode(hex).unwrap()), Ok(want));
}

#[test]
fn a_search_and_a_store_together_are_malformed() {
    // §10.3: `store` is "never together with `search`".
    let mut r = protoc_request();
    r.store = Some(p2pwire_ed3k::kadmsg::Store::default());
    assert_eq!(KadRequest::decode(&r.encode()), Err(HelloError::Malformed));
}

#[test]
fn a_target_that_is_not_sixteen_bytes_is_malformed() {
    let mut r = protoc_request();
    r.target = vec![0u8; 15];
    assert_eq!(
        KadRequest::decode(&r.encode()),
        Err(HelloError::BadEndpoint { len: 15, want: 16 })
    );
}

#[test]
fn every_kind_round_trips_and_unknown_reads_as_none() {
    for n in 0..=18u32 {
        let k = Kind::from_u32(n);
        assert_eq!(k.to_u32(), n, "kind {n} round-trips");
    }
    assert_eq!(Kind::from_u32(19), Kind::None, "unknown kind is find-nodes-only");
    assert_eq!(Kind::from_u32(999), Kind::None);
    // The names the spec lists, spot-checked at both ends of the range.
    assert_eq!(Kind::from_u32(1), Kind::Source);
    assert_eq!(Kind::from_u32(18), Kind::Svc);
}

#[test]
fn every_store_result_round_trips_and_unknown_reads_as_stored() {
    for n in 0..=6u32 {
        assert_eq!(StoreResult::from_u32(n).to_u32(), n, "result {n}");
    }
    // §10.3: "entries missing from a shorter list read as STORED", so an unknown value is
    // the benign default rather than an error.
    assert_eq!(StoreResult::from_u32(7), StoreResult::Stored);
}

#[test]
fn the_query_and_store_caps_are_the_specs_numbers() {
    // §10.3: "at most 64 terms with `all`"; "a Store holds at most 256 records".
    assert_eq!(MAX_QUERY_TERMS, 64);
    assert_eq!(MAX_STORE_RECORDS, 256);

    let mut q = Query::default();
    q.all = (0..64).map(|i| format!("w{i}")).collect();
    let mut r = protoc_request();
    r.search = Some(q.clone());
    assert!(KadRequest::decode(&r.encode()).is_ok(), "64 terms is allowed");

    q.none = vec!["x".to_owned()];
    r.search = Some(q);
    assert_eq!(KadRequest::decode(&r.encode()), Err(HelloError::Malformed), "65 terms is not");
}

#[test]
fn the_want_bits_are_ipv4_then_ipv6() {
    // §10.3: "bit 0: IPv4 contacts, bit 1: IPv6 contacts; 0 = no contacts".
    assert_eq!((WANT_V4, WANT_V6), (1, 2));
    let mut r = protoc_request();
    r.want = WANT_V4;
    r.search = None;
    r.kind = Kind::None;
    assert_eq!(KadRequest::decode(&r.encode()).unwrap().want, 1);
    r.want = 0;
    assert_eq!(KadRequest::decode(&r.encode()).unwrap().want, 0);
}

#[test]
fn answer_nodes_must_be_whole_compact_nodes() {
    // §5.4: 22 bytes for IPv4, 34 for IPv6.
    let mut a = KadAnswer::default();
    a.nodes4 = vec![0u8; 23];
    assert_eq!(
        KadAnswer::decode(&a.encode()),
        Err(HelloError::BadEndpoint { len: 23, want: 22 })
    );
    a.nodes4 = vec![0u8; 44];
    assert!(KadAnswer::decode(&a.encode()).is_ok(), "two whole nodes is fine");
}

#[test]
fn answer_keys_are_thirty_two_bytes() {
    // §10.3: `repeated bytes keys = 9; // 32 B publisher keys`.
    let mut a = KadAnswer::default();
    a.keys = vec![vec![0u8; 31]];
    assert_eq!(
        KadAnswer::decode(&a.encode()),
        Err(HelloError::BadEndpoint { len: 31, want: 32 })
    );
}
