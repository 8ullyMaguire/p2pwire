//! The smallest legal search frame, and the empty query that is not one.

use p2pwire_fopnu::SearchQuery;

const HEAD: [u8; 4] = [0x6d, 0x6e, 0xdd, 0x8a];
const MARKER: [u8; 7] = [0x16, 0x34, 0x16, 0xca, 0x2a, 0x6a, 0x1a];
const FOOT: [u8; 3] = [0x23, 0x51, 0x06];

fn frame(query: &[u8]) -> Vec<u8> {
    // `a3` form: 21-byte prefix, then the query, then the foot and the 16-byte tail.
    let mut f = vec![0u8; 21 + query.len() + 3 + 16];
    f[0..4].copy_from_slice(&HEAD);
    f[12] = 0xa3;
    f[13..20].copy_from_slice(&MARKER);
    f[20] = 0x3b; // the per-frame counter
    f[21..21 + query.len()].copy_from_slice(query);
    let q = 21 + query.len();
    f[q..q + 3].copy_from_slice(&FOOT);
    f
}

#[test]
fn an_empty_query_is_not_a_search() {
    // A 40-byte frame has the whole prefix and no room for a query. The length guard allows it
    // and `query_end <= prefix` refuses it, so the boundary is decided there, not earlier.
    assert!(SearchQuery::parse(&frame(b"")).is_none());

    let one = frame(b"a");
    assert_eq!(one.len(), 41);
    let q = SearchQuery::parse(&one).expect("one byte of query is the minimum");
    assert_eq!(q.query, b"a");
    assert_eq!(q.counter, 0x3b);
    assert_eq!(q.lead, 0xa3);
    assert!(q.ext.is_empty());
    assert_eq!(q.tail.len(), 16);
    assert_eq!(q.to_vec(), one, "re-emits byte for byte");
}
