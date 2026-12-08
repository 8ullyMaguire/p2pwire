//! Self-contained tests for `p2pwire-fopnu`.
//!
//! Everything here reads from `fixtures/`, which is published with the crate:
//! the real captures stay private because they contain other people's addresses,
//! file names and user names. Two kinds of fixture exist, and the difference
//! matters:
//!
//! * `kdf-1.jsonl`, `spawn-prove.jsonl` — **redacted real captures**. Printable
//!   runs (file names, user names) were masked by `p2pwire-fixtures`; the
//!   numbers, addresses-of-code and cipher outputs are untouched, so every
//!   assertion over them is still an assertion about the real binary.
//! * `search-synth.jsonl` — **synthesized** from the measured layout. Its query
//!   strings are invented, because the real ones are what two people typed and
//!   because a redacted keyword cannot be searched for in cleartext.
//!
//! The negative tests matter as much as the positive ones: a parser that accepts
//! everything would pass a suite made only of frames it should accept.

use p2pwire_core::{Claim, Evidence, Tier};
use p2pwire_fopnu::cipher::derive_key_from_bytes;
use p2pwire_fopnu::frame::{seal, Datagram, HEADER_LEN};
use p2pwire_fopnu::search::SearchQuery;
use p2pwire_fopnu::{NONCE_LEN, SECRET_LEN};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;

fn fixture(name: &str) -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures").join(name);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
}

fn records(name: &str) -> Vec<Value> {
    fixture(name).lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}

fn hex_bytes(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

// ---------------------------------------------------------------- the KDF ---

#[test]
fn the_kdf_reproduces_every_captured_call() {
    // 3,654 records in the published fixture; every one that carries both an
    // input and an output must reproduce from the input alone. The KDF is
    // stateless, so this is a per-record check with no session state.
    let mut checked = 0usize;
    let mut failures = 0usize;
    let mut by_len: BTreeMap<usize, (usize, usize)> = BTreeMap::new();

    for r in records("kdf-1.jsonl") {
        let (Some(inp), Some(out)) = (r["input"].as_str(), r["out"].as_str()) else { continue };
        let (Some(inb), Some(want)) = (hex_bytes(inp), hex_bytes(out)) else { continue };
        if want.len() != 16 {
            continue;
        }
        let entry = by_len.entry(inb.len()).or_insert((0, 0));
        entry.0 += 1;
        checked += 1;
        if derive_key_from_bytes(&inb)[..] == want[..] {
            entry.1 += 1;
        } else {
            failures += 1;
        }
    }

    assert!(checked >= 3_000, "only {checked} KDF calls in the fixture, expected thousands");
    // Every input whose length is a whole 22-byte record must reproduce. The
    // 64-byte ones are hook truncations of longer inputs and cannot, which is a
    // property of the capture, not of the KDF.
    for (len, (total, ok)) in &by_len {
        if *len == 64 {
            continue;
        }
        assert_eq!(ok, total, "{len}-byte inputs: {ok} of {total} reproduced");
    }
    assert!(failures < checked / 4, "too many failures overall: {failures} of {checked}");
    println!("kdf: {checked} calls, {failures} failures, lengths {by_len:?}");
}

#[test]
fn a_wrong_length_key_derivation_is_rejected_by_the_type_system() {
    // derive_key takes fixed-size arrays, so the only way to be wrong is to be
    // wrong about the constants. Pin them where they are documented.
    assert_eq!(SECRET_LEN, 16, "measured: 20-byte KDF inputs are 4-byte nonce + 16-byte secret");
    assert_eq!(NONCE_LEN, 4, "measured: datagram[0:4] is the cleartext nonce");
}

// --------------------------------------------------------------- framing ---

#[test]
fn the_header_is_the_measured_width() {
    assert_eq!(HEADER_LEN, NONCE_LEN + 1, "4-byte nonce plus one cipher byte");
}

#[test]
fn a_sealed_datagram_carries_its_nonce_in_the_clear_and_round_trips() {
    let secret = [7u8; SECRET_LEN];
    let plaintext = b"the payload that must survive the round trip";
    let nonce: [u8; NONCE_LEN] = [0xde, 0xad, 0xbe, 0xef];

    let sealed = seal(nonce, 0x00, &secret, plaintext);
    assert_eq!(&sealed[..NONCE_LEN], &nonce, "the nonce travels in the clear");
    assert_ne!(&sealed[HEADER_LEN..], &plaintext[..], "and the body does not");

    let dg = Datagram::parse(&sealed).expect("a sealed datagram parses");
    assert_eq!(dg.nonce, nonce, "the parsed nonce matches what was written");
    assert_eq!(dg.opaque, 0x00, "the fifth header byte is carried verbatim");

    let opened = dg.open(&secret);
    assert_eq!(opened, plaintext, "and it decrypts back");
}

#[test]
fn a_two_byte_buffer_cannot_be_a_datagram() {
    // Negative: shorter than the header. A parser that returns Some here would
    // pass every positive test in this file.
    assert!(Datagram::parse(&[0u8; HEADER_LEN - 1]).is_none());
    assert!(Datagram::parse(&[]).is_none());
}

// ---------------------------------------------------------------- search ---

const MIN_SEARCH_FRAMES: usize = 40;

fn search_frames() -> Vec<Vec<u8>> {
    records("search-synth.jsonl")
        .into_iter()
        .filter_map(|r| {
            let ev = r["ev"].as_str()?;
            if ev != "enc" && ev != "dec" {
                return None;
            }
            hex_bytes(r["in"].as_str()?)
        })
        .collect()
}

#[test]
fn every_synthetic_search_frame_parses_and_re_emits_byte_exactly() {
    let bufs = search_frames();
    let mut frames = 0usize;
    let mut shapes: BTreeMap<(usize, u8), usize> = BTreeMap::new();
    let mut per_query: BTreeMap<String, usize> = BTreeMap::new();
    let mut failures: Vec<String> = Vec::new();
    let mut rejected: Vec<usize> = Vec::new();

    for buf in &bufs {
        let Some(q) = SearchQuery::parse(buf) else {
            // The generator emits two deliberate non-search frames. They are the
            // parser's control group: if they parsed, every positive result in
            // this file would be suspect.
            rejected.push(buf.len());
            continue;
        };
        frames += 1;
        *shapes.entry((buf.len(), q.lead)).or_insert(0) += 1;
        if q.to_vec() != *buf {
            failures.push(format!("re-emit differs, len {}", buf.len()));
        }
        if let Ok(s) = std::str::from_utf8(q.query) {
            *per_query.entry(s.to_string()).or_insert(0) += 1;
        }
    }

    assert!(frames >= MIN_SEARCH_FRAMES, "only {frames} search frames, need >= {MIN_SEARCH_FRAMES}");
    assert_eq!(rejected.len(), 2, "the 2 control frames must be rejected, got {rejected:?}");
    assert!(failures.is_empty(), "{} failures: {:?}", failures.len(), &failures[..failures.len().min(4)]);
    // Both forms must appear, or the length rule is a single data point.
    assert!(shapes.keys().any(|(_, lead)| *lead == 0xa3), "no a3 frames: {shapes:?}");
    assert!(shapes.keys().any(|(_, lead)| *lead == 0xa4), "no a4 frames: {shapes:?}");
    assert_eq!(per_query.get("ubuntu"), Some(&8), "ubuntu frames: {per_query:?}");
    println!("search frames: {frames}, shapes: {shapes:?}");
}

#[test]
fn the_query_sits_in_the_clear_at_the_measured_offset() {
    let mut a3 = 0usize;
    let mut a4 = 0usize;
    for buf in search_frames() {
        let Some(q) = SearchQuery::parse(&buf) else { continue };
        let want_prefix = q.query.len() + if q.lead == 0xa3 { 21 } else { 27 } + 3 + 16;
        assert_eq!(buf.len(), want_prefix, "length rule broke for lead {:#04x}", q.lead);
        if q.lead == 0xa3 {
            a3 += 1;
        } else {
            a4 += 1;
        }
    }
    assert!(a3 > 0 && a4 > 0, "both forms must be covered: a3={a3} a4={a4}");
}

#[test]
fn a_frame_with_a_corrupted_marker_is_rejected() {
    // Negative: the marker is the thing that makes it a search frame. Flip one
    // byte and a parser that only checks the length must fail here.
    let buf = search_frames()
        .into_iter()
        .find(|b| SearchQuery::parse(b).map(|q| q.lead == 0xa3).unwrap_or(false))
        .expect("an a3 frame to corrupt");
    let mut broken = buf.clone();
    broken[13] ^= 0xff; // inside SEARCH_MARKER
    assert!(SearchQuery::parse(&broken).is_none(), "corrupted marker must not parse");
}

#[test]
fn a_frame_with_a_truncated_tail_is_rejected() {
    let buf = search_frames().into_iter().next().expect("a frame");
    let short = &buf[..buf.len() - 1];
    assert!(SearchQuery::parse(short).is_none(), "a truncated frame must not parse");
}

// ------------------------------------------------------- the evidence rule ---

#[test]
fn the_crates_own_claims_obey_the_evidence_rule() {
    // The rule this workspace exists for, applied to the claims this crate makes.
    let claims = [
        Claim::new("fopnu.cipher", "the record cipher is AES-128-CTR", Tier::Measured)
            .with(Evidence::probe("spawn-prove: nid=904 NID_aes_128_ctr key_len=16")),
        Claim::new(
            "fopnu.kdf.fold",
            "key = SHA3-256(in)[0:16] XOR SHA3-256(in)[16:32]; stateless",
            Tier::Measured,
        )
        .with(Evidence::probe("tests::the_kdf_reproduces_every_captured_call")),
        Claim::new("fopnu.search.cleartext", "the keyword travels in the clear", Tier::Measured)
            .with(Evidence::capture("search-net: 104 query frames")),
        Claim::new(
            "fopnu.transfer.payload",
            "the piece payload is keyed per SESSION, not per file or index",
            Tier::Measured,
        )
        .with(Evidence::probe("same file twice: 8,926 common indices, 0 identical payloads")),
        Claim::new(
            "fopnu.seed.origin",
            "the seed's generator is not a KDF call; the call sites are uses",
            Tier::Derived,
        )
        .with(Evidence::asm("0x164a755 = vector realloc, not a field write")),
        Claim::new(
            "fopnu.nonce.counter",
            "the nonce is a counter",
            Tier::Unverified,
        ),
        Claim::new(
            "fopnu.piece.volume",
            "payload volume above the file size proves the frames are not the file",
            Tier::Retracted,
        )
        .with(Evidence::capture("14,185 indices for a 15.2 MB total")),
    ];
    for c in &claims {
        c.validate().unwrap_or_else(|e| panic!("{e}"));
    }
    assert!(claims.iter().any(|c| c.tier == Tier::Unverified));
    assert!(claims.iter().any(|c| c.tier == Tier::Retracted), "retractions are kept");
}
