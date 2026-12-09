//! `Template::to_vec` claims to "re-emit the payload exactly as parsed". Only the
//! marker's LAST byte was ever unchecked: `find_marker` validates prefix and suffix,
//! so flipping `MARKER_TAIL[4]` still parses, and only a round-trip notices.

use p2pwire_fopnu::template::{Template, MARKER_LEADS, MARKER_TAIL};

#[test]
fn a_parsed_payload_re_emits_byte_for_byte() {
    let mut p = vec![0u8; 12]; // a3/a4 sit at offset 12
    p.push(MARKER_LEADS[0]); // 0xa3
    p.extend_from_slice(&MARKER_TAIL);
    p.extend_from_slice(b"body");
    let t = Template::parse(&p).expect("carries a marker");
    assert_eq!(t.to_vec(), p, "re-emission must be exact, marker tail included");
}

#[test]
fn the_marker_tail_is_the_observed_bytes() {
    // From `captures/spawn-prove.jsonl`; the two middle bytes are wildcards on the wire
    // but the template carries what was observed.
    assert_eq!(MARKER_TAIL, [0x18, 0x52, 0x8f, 0x85, 0x1b]);
}
