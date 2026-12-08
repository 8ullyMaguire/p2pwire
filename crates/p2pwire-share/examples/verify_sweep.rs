//! Conformance sweep against the reference implementation.
//!
//! Usage: `cargo run -p p2pwire-share --example verify_sweep -- <tsv>`
//!
//! The file is `host<TAB>port<TAB>node-id` per line, produced by running the Java
//! `Sweep` driver. Every line is checked in both directions: the crate must produce the
//! reference's string from the host and port, and must recover the host and port from it.

use p2pwire_share::NodeId;

fn main() {
    let path = std::env::args().nth(1).expect("a tsv path");
    let text = std::fs::read_to_string(&path).expect("read the sweep file");
    let (mut ok, mut bad) = (0usize, 0usize);
    for (i, line) in text.lines().enumerate() {
        let mut parts = line.split('\t');
        let host = parts.next().expect("host");
        let port: u16 = parts.next().expect("port").parse().expect("port");
        let want = parts.next().expect("node id").trim();
        let node = NodeId { host: host.to_string(), port };
        let got = node.encode();
        let back = NodeId::decode(want);
        let enc_ok = got == want;
        let dec_ok = matches!(&back, Ok(n) if n == &node);
        if enc_ok && dec_ok {
            ok += 1;
        } else {
            bad += 1;
            if bad <= 5 {
                println!("line {}: host=[{host}] port={port}\n  want {want}\n  got  {got}\n  back {back:?}", i + 1);
            }
        }
    }
    println!("agree={ok} differ={bad} total={}", ok + bad);
    std::process::exit(if bad == 0 { 0 } else { 1 });
}
