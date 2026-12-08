//! The conformance sweep, as a test over a committed fixture.
//!
//! `tests/fixtures/share_sweep.tsv` is `host<TAB>port<TAB>node-id` for 300 host/port pairs,
//! produced by running the reference implementation:
//!
//! ```text
//! javac -encoding UTF-8 Sweep.java && java Sweep > share_sweep.tsv
//! ```
//!
//! with `Random(20261209L)`, four-octet dotted quads, 1..20 character names with an optional
//! `.net`, and empty hosts. The fixture is committed so the claim in `tests/claims.rs` is
//! reproducible from this repository alone: the reference's output is the oracle, and the
//! crate must reproduce every line in both directions.

use p2pwire_share::NodeId;

const SWEEP: &str = include_str!("fixtures/share_sweep.tsv");

#[test]
fn the_reference_and_the_crate_agree_on_three_hundred_nodes_both_ways() {
    let mut agree = 0usize;
    let mut differ = Vec::new();
    for (i, line) in SWEEP.lines().enumerate() {
        let mut parts = line.split('\t');
        let host = parts.next().expect("host");
        let port: u16 = parts.next().expect("port").parse().expect("port");
        let want = parts.next().expect("node id").trim();
        let node = NodeId { host: host.to_string(), port };
        if node.encode() != want {
            differ.push(format!("line {}: encode differs for [{host}]:{port}", i + 1));
            continue;
        }
        match NodeId::decode(want) {
            Ok(n) if n == node => agree += 1,
            other => differ.push(format!("line {}: decode gave {other:?}", i + 1)),
        }
    }
    assert!(differ.is_empty(), "{}", differ.join("\n"));
    assert_eq!(agree, 300);
    assert_eq!(SWEEP.lines().count(), 300);
}
