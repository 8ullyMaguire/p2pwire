//! Header conformance against the shipping client, over a committed fixture.
//!
//! `tests/fixtures/filetopia_sweep.tsv` is `tag<TAB>type<TAB>len<TAB>wire-hex`, 278 rows
//! produced by executing the client's own `Header` class:
//!
//! ```text
//! javac -cp . Sweep.java && java -cp . Sweep > filetopia_sweep.tsv
//! ```
//!
//! — all six types against thirteen boundary lengths (0, 1, 2, 3, 127, 128, 255, 256, 257,
//! 4095, 4096, 65534, 65535), then 200 random `(type, len)` pairs from `Random(20261209L)`,
//! each also round-tripped through `Header.decodeHeader` inside Java so a row exists only if
//! the client itself could read it back.
//!
//! The fixture is committed so the claim is reproducible from this repository alone.

use p2pwire_filetopia::header::{Header, HeaderType};

const SWEEP: &str = include_str!("fixtures/filetopia_sweep.tsv");

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn the_crate_and_the_client_agree_on_all_two_hundred_and_seventy_eight_headers() {
    let mut agree = 0usize;
    let mut differ = Vec::new();
    for (n, line) in SWEEP.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut f = line.split('\t');
        let _tag = f.next().expect("tag");
        let kind: u8 = f.next().expect("type").parse().expect("type");
        let len: u16 = f.next().expect("len").parse().expect("len");
        let want = f.next().expect("wire").trim();
        let h = Header {
            kind: HeaderType::from_u8(kind).expect("declared type"),
            len,
        };
        if hex(&h.encode()) != want {
            differ.push(format!("row {}: encode type {kind} len {len} != {want}", n + 1));
            continue;
        }
        let raw: Vec<u8> = (0..want.len() / 2)
            .map(|i| u8::from_str_radix(&want[i * 2..i * 2 + 2], 16).expect("hex"))
            .collect();
        match Header::decode(&raw) {
            Ok(d) if d == h => agree += 1,
            other => differ.push(format!("row {}: decode gave {other:?}", n + 1)),
        }
    }
    assert!(differ.is_empty(), "{}", differ.join("\n"));
    assert_eq!(agree, 278);
    assert_eq!(SWEEP.lines().filter(|l| !l.trim().is_empty()).count(), 278);
}

#[test]
fn every_declared_type_appears_in_the_boundary_block() {
    let mut seen = [false; 6];
    for line in SWEEP.lines().take(78) {
        let mut f = line.split('\t');
        let _ = f.next();
        let kind: u8 = f.next().expect("type").parse().expect("type");
        let idx = (kind - 181) as usize;
        seen[idx] = true;
    }
    assert_eq!(seen, [true; 6]);
}
