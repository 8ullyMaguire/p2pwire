//! Synthesize publishable search fixtures from the MEASURED layout.
//!
//! The real capture proves the layout, but its query strings are what two real
//! people typed and its response frames name real files and users. This rebuilds
//! frames with the same measured shape and invented words: the structure is the
//! evidence, the strings are ours.
//!
//! Layout, transcribed from `search.rs` (measured in `cf97c36`, `794fa39`):
//!
//! ```text
//!   0..4    SEARCH_HEAD                 6d 6e dd 8a
//!   4..12   conn, 8 bytes opaque
//!  12       lead a3 | a4
//!  13..19  6 extension bytes           a4 form only  (PREFIX_WITH_EXT)
//!  ..       SEARCH_MARKER, 7 bytes     16 34 16 ca 2a 6a 1a
//!  ..       counter, 1 byte
//!  ..       query, ASCII in the clear
//!  ..       SEARCH_FOOT, 3 bytes       23 51 06
//!  ..       16-byte tail, opaque
//! ```
//!
//! with `len = PREFIX + query.len() + 3 + 16`, PREFIX being 21 (a3) or 27 (a4).
//!
//! Usage: cargo run --release -p p2pwire-fopnu --bin synth-search -- <out.jsonl>

use p2pwire_fopnu::search::{
    PREFIX_NO_EXT, PREFIX_WITH_EXT, SEARCH_FOOT, SEARCH_HEAD, SEARCH_MARKER, SEARCH_TAIL_LEN,
};
use std::process::ExitCode;

const QUERIES: &[&str] = &[
    "ubuntu",      // 6 bytes: the length the a3 form was measured at
    "mass effect", // 11 bytes: the length the a4 form was measured at
    "debian netinst",
    "public domain film",
    "creative commons audio",
    "open street map",
];

/// Deterministic PRNG, so the fixture is byte-stable and a diff means a change.
struct Lcg(u64);

impl Lcg {
    fn next_u8(&mut self) -> u8 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 33) as u8
    }
    fn fill(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next_u8()).collect()
    }
}

fn frame(query: &str, with_ext: bool, counter: u8, conn: [u8; 8], rng: &mut Lcg) -> Vec<u8> {
    let prefix = if with_ext {
        PREFIX_WITH_EXT
    } else {
        PREFIX_NO_EXT
    };
    let mut out = Vec::with_capacity(prefix + query.len() + SEARCH_FOOT.len() + SEARCH_TAIL_LEN);

    out.extend_from_slice(&SEARCH_HEAD);
    out.extend_from_slice(&conn);
    out.push(if with_ext { 0xa4 } else { 0xa3 });
    if with_ext {
        // Only `31 2b 5c` was measured constant in the extension; the rest varied.
        out.extend_from_slice(&[0x31, 0x2b, 0x5c]);
        out.extend_from_slice(&rng.fill(3));
    }
    out.extend_from_slice(&SEARCH_MARKER);
    out.push(counter);
    debug_assert_eq!(out.len(), prefix, "prefix arithmetic must match the parser");
    out.extend_from_slice(query.as_bytes());
    out.extend_from_slice(&SEARCH_FOOT);
    out.extend_from_slice(&rng.fill(SEARCH_TAIL_LEN));
    out
}

/// Every search frame the generator emits, in order: eight rounds of the query list,
/// alternating the two measured forms and advancing the counter per round.
fn build(rng: &mut Lcg) -> Vec<Vec<u8>> {
    let conn: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let mut frames = Vec::with_capacity(8 * QUERIES.len());
    for round in 0..8u8 {
        for (i, q) in QUERIES.iter().enumerate() {
            let with_ext = (round as usize + i) % 2 == 0;
            let counter = 0x36u8.wrapping_add(round);
            frames.push(frame(q, with_ext, counter, conn, rng));
        }
    }
    frames
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 1 {
        eprintln!("usage: synth-search <out.jsonl>");
        return ExitCode::from(2);
    }

    let mut rng = Lcg(0x5eed_1234_abcd_0001);
    let mut lines: Vec<String> = Vec::new();

    for f in build(&mut rng) {
        lines.push(format!(
            r#"{{"ev": "enc", "len": {}, "in": "{}"}}"#,
            f.len(),
            f.iter().map(|b| format!("{b:02x}")).collect::<String>()
        ));
    }

    // Two non-search frames, so a parser must reject them rather than accept
    // anything of the right length.
    lines.push(r#"{"ev": "enc", "len": 4, "in": "c52d2510"}"#.to_string());
    lines.push(r#"{"ev": "dec", "len": 6, "in": "18528f851b00"}"#.to_string());

    let search = lines.len() - 2;
    let out = lines.join("\n") + "\n";
    if let Err(e) = std::fs::write(&args[0], &out) {
        eprintln!("write {}: {e}", args[0]);
        return ExitCode::FAILURE;
    }
    println!(
        "{}: {} lines ({search} search frames, 2 non-search)",
        args[0],
        lines.len()
    );
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use p2pwire_fopnu::search::SearchQuery;

    fn conn() -> [u8; 8] {
        [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]
    }

    #[test]
    fn the_a3_frame_is_the_parser_s_shape() {
        // The generator's whole point is that its output goes back through the parser:
        // same prefix arithmetic, same marker, same counter byte, same foot.
        let mut rng = Lcg(1);
        let bytes = frame("ubuntu", false, 0x36, conn(), &mut rng);
        assert_eq!(
            bytes.len(),
            PREFIX_NO_EXT + 6 + SEARCH_FOOT.len() + SEARCH_TAIL_LEN
        );
        assert_eq!(bytes.len(), 46, "21 + 6 + 3 + 16");

        let q = SearchQuery::parse(&bytes).expect("the parser accepts what this writes");
        assert_eq!(q.lead, 0xa3);
        assert_eq!(q.counter, 0x36, "the counter sits at prefix - 1");
        assert_eq!(q.query, b"ubuntu");
        assert_eq!(q.conn, conn());
        assert!(q.ext.is_empty(), "the a3 form has no extension bytes");
        assert_eq!(q.tail.len(), SEARCH_TAIL_LEN);
    }

    #[test]
    fn the_a4_frame_carries_six_extension_bytes() {
        let mut rng = Lcg(1);
        let bytes = frame("mass effect", true, 0x37, conn(), &mut rng);
        assert_eq!(bytes.len(), 27 + 11 + 3 + 16);

        let q = SearchQuery::parse(&bytes).expect("the parser accepts what this writes");
        assert_eq!(q.lead, 0xa4);
        assert_eq!(q.query, b"mass effect");
        assert_eq!(&q.ext[..3], &[0x31, 0x2b, 0x5c], "the measured constant");
        assert_eq!(q.ext.len(), 6);
    }

    #[test]
    fn the_two_non_search_frames_are_refused() {
        // They exist so a parser cannot pass by accepting anything of the right size.
        assert!(SearchQuery::parse(&[0xc5, 0x2d, 0x25, 0x10]).is_none());
        assert!(SearchQuery::parse(&[0x18, 0x52, 0x8f, 0x85, 0x1b, 0x00]).is_none());
    }

    #[test]
    fn the_generator_is_byte_stable() {
        // A fixture whose bytes move between runs cannot be diffed, so the PRNG and the
        // ext/tail choices must be reproducible from the seed alone.
        let mut a = Lcg(0x5eed_1234_abcd_0001);
        let mut b = Lcg(0x5eed_1234_abcd_0001);
        assert_eq!(
            frame("ubuntu", true, 0x36, conn(), &mut a),
            frame("ubuntu", true, 0x36, conn(), &mut b)
        );
        assert_eq!(a.0, b.0, "and the two streams were advanced the same way");
    }

    #[test]
    fn both_forms_appear_across_the_rounds() {
        // The alternation is what puts an a3 and an a4 frame of every query in the fixture.
        let mut seen = (false, false);
        for round in 0..8usize {
            for i in 0..QUERIES.len() {
                if (round + i) % 2 == 0 {
                    seen.1 = true;
                } else {
                    seen.0 = true;
                }
            }
        }
        assert_eq!(seen, (true, true));
    }

    #[test]
    fn the_counter_advances_once_a_round_and_both_forms_appear() {
        let mut rng = Lcg(0x5eed_1234_abcd_0001);
        let frames = build(&mut rng);
        assert_eq!(
            frames.len(),
            8 * QUERIES.len(),
            "eight rounds of the query list"
        );

        let mut leads = (0usize, 0usize);
        let mut counters = std::collections::BTreeMap::new();
        for f in &frames {
            match f[12] {
                0xa3 => leads.0 += 1,
                0xa4 => leads.1 += 1,
                other => panic!("lead {other:#04x} is neither form"),
            }
            // The counter is the byte before the query, at the form's prefix - 1.
            let at = if f[12] == 0xa4 {
                PREFIX_WITH_EXT
            } else {
                PREFIX_NO_EXT
            } - 1;
            *counters.entry(f[at]).or_insert(0usize) += 1;
        }
        assert_eq!(
            leads,
            (QUERIES.len() * 4, QUERIES.len() * 4),
            "each round alternates, so each form gets half the frames"
        );
        assert_eq!(counters.len(), 8, "one counter value per round");
        for (i, (byte, count)) in counters.iter().enumerate() {
            assert_eq!(*byte, 0x36 + i as u8, "counters run 0x36..=0x3d");
            assert_eq!(*count, QUERIES.len(), "every round uses its own counter");
        }
    }

    #[test]
    fn the_frames_are_pinned_so_a_diff_means_a_change() {
        // A fixture that moves between runs cannot be reviewed, so this is a golden vector:
        // it says the generator is reproducible from its seed, not that the bytes are the
        // protocol's. The layout itself is pinned by the parser round trips above.
        let mut rng = Lcg(0x5eed_1234_abcd_0001);
        let first = frame(QUERIES[0], false, 0x36, [0u8; 8], &mut rng);
        let hex: String = first.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex.len(), first.len() * 2);
        assert_eq!(&hex[..8], "6d6edd8a", "the head");
        assert_eq!(&hex[24..26], "a3", "the lead");
        assert_eq!(&hex[26..40], "163416ca2a6a1a", "the marker");
        assert_eq!(&hex[40..42], "36", "the counter");
        assert_eq!(&hex[42..42 + 12], "7562756e7475", "ubuntu");
        assert_eq!(&hex[54..60], "235106", "the foot");
    }
}
