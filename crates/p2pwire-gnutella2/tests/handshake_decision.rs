//! `Decision::accept` — the three rules that decide whether a G2 connection is kept.
//!
//! Written from three mutants that survived against the whole crate: a status of 201 being
//! accepted, one direction of G2 being enough, and `Accept-Encoding: DEFLATE` not counting.

use p2pwire_gnutella2::handshake::{Block, Decision, StatusKind};
use std::collections::BTreeMap;

fn block(code: u16, headers: &[(&str, &str)]) -> Block {
    let mut m = BTreeMap::new();
    for (k, v) in headers {
        m.insert(k.to_ascii_lowercase(), v.to_string());
    }
    Block { kind: StatusKind::Response(code), headers: m }
}

const BOTH: &[(&str, &str)] = &[
    ("content-type", "application/x-gnutella2"),
    ("accept", "application/x-gnutella2"),
];

#[test]
fn a_status_other_than_200_is_rejected_in_both_directions() {
    assert!(
        matches!(Decision::accept(&block(201, BOTH), true), Decision::Reject(201)),
        "201 is not 200"
    );
    assert!(
        matches!(Decision::accept(&block(503, BOTH), true), Decision::Reject(503)),
        "and neither is 503"
    );
    assert!(matches!(Decision::accept(&block(200, BOTH), true), Decision::Accept { .. }));
}

#[test]
fn one_direction_of_g2_is_not_enough() {
    // Offers to send, will not receive.
    let sends_only = block(200, &[("content-type", "application/x-gnutella2")]);
    assert!(matches!(Decision::accept(&sends_only, true), Decision::Reject(503)));

    // Will receive, does not offer to send.
    let accepts_only = block(200, &[("accept", "application/x-gnutella2")]);
    assert!(matches!(Decision::accept(&accepts_only, true), Decision::Reject(503)));
}

#[test]
fn accept_encoding_deflate_counts_in_any_case_and_inside_a_list() {
    let d = block(
        200,
        &[
            ("content-type", "application/x-gnutella2"),
            ("accept", "application/x-gnutella2"),
            ("accept-encoding", "gzip, DEFLATE"),
        ],
    );
    match Decision::accept(&d, true) {
        Decision::Accept { recv_deflate, .. } => assert!(recv_deflate, "DEFLATE in a list counts"),
        other => panic!("{other:?}"),
    }

    // `Content-Encoding: DEFLATE` is the peer declaring it will compress; that is
    // `send_deflate`, a different header from `Accept-Encoding`.
    let sends = block(
        200,
        &[
            ("content-type", "application/x-gnutella2"),
            ("accept", "application/x-gnutella2"),
            ("content-encoding", "DEFLATE"),
        ],
    );
    match Decision::accept(&sends, true) {
        Decision::Accept { send_deflate, .. } => assert!(send_deflate, "DEFLATE in any case"),
        other => panic!("{other:?}"),
    }

    let lower = block(
        200,
        &[
            ("content-type", "application/x-gnutella2"),
            ("accept", "application/x-gnutella2"),
            ("accept-encoding", "deflate"),
        ],
    );
    match Decision::accept(&lower, true) {
        Decision::Accept { recv_deflate, .. } => assert!(recv_deflate),
        other => panic!("{other:?}"),
    }
}
