//! The frame template shared by every captured plaintext.
//!
//! # Why this replaced a "cell stream"
//!
//! The plan described payloads as `[6-byte token][0x36]` cells at stride 7. That is
//! a real but *weak* structure: only 103 of 201 captured plaintexts contain a
//! stride-7 run at all, and 98 of them hold no `0x36` whatsoever. A run of length 1
//! is just "two bytes 7 apart happen to be 0x36", and in the big classes that is
//! all that was ever measured. Forcing every payload into a cell stream produced 83
//! gate failures.
//!
//! What is actually there, measured over all 201 plaintexts in
//! `captures/spawn-prove.jsonl`, is a **marker**: five constant bytes preceded by
//! exactly one lead byte from a four-value set. It occurs exactly once in every
//! payload that has it, and nowhere in the six payload classes that do not.
//!
//! # Measured rule -- 201 of 201 payloads, no exceptions
//!
//! ```text
//! tail          18 52 8f 85 1b        in every marked payload, exactly once
//! lead byte     a3 | a4 | a5 | a6     in every marked payload, and nothing else
//! lead position 12                     when the lead is a3 or a4
//!                8                     when the lead is a5 or a6
//! ```
//!
//! Per class: 41-byte (66×, lead a4 at 13), 39-byte (1×, a3 at 13), 97-byte (41×,
//! a5 at 9), 55-byte (2×, a5 at 9), 90-byte (1×, a5 at 9), 1084 (9×), 1091 (20×),
//! 1105 (17×) all a6 at 9. The six classes 89 (34), 25 (4), 29 (2), 36 (2), 78 (1)
//! and 64 (1) -- 44 payloads -- carry neither the tail nor a lead byte, and are
//! recorded as opaque rather than forced into the template.
//!
//! # Measured negatives -- do not re-derive these
//!
//! * The trailing 16 bytes are **not** a truncated hash of the rest: 0/201 for
//!   `sha3_256(body)[0:16]`, `sha3_256(body)[16:32]`, `sha256` (both halves),
//!   `blake2b`, and the xor of the two sha3 halves. Re-tested on the 66-buffer
//!   41-byte class, whose body is exactly 25 bytes -- the `len >= 0x19` gate the
//!   decompiled key routine uses -- and still 0/66.
//! * There is no single global marker offset: it is 9 or 13, decided by the lead
//!   byte. An earlier version of this file claimed "9 in the big classes, 13 in the
//!   41-byte class, lead a5/a6" and the gate caught three separate errors in it.
//!
//! Nothing here is mapped to a message name. The plan records 2 of 72 tokens named
//! and neither of them is this marker.

/// The five bytes of the marker. **Two of them are not constant.**
///
/// Measured across the live capture (`captures/search-frozen.jsonl`, 3,226 marked
/// plaintexts): `18 52 ?? ?? 1b` is common to all of them, and the two middle bytes
/// take many values -- `b1 52` in 69 %, then `30 1b`, `ce ce`, `c4 6b`, `38 72` and
/// a long tail. `8f 85` was read off a single earlier capture and is that capture's
/// value, not a constant. An earlier version of this file asserted all five and the
/// full live capture refuted it.
///
/// [`MARKER_TAIL`] keeps the observed value from `captures/spawn-prove.jsonl` so the
/// narrow gate over that capture still means something; the general form is
/// [`MARKER_PREFIX`] + two wildcards + [`MARKER_SUFFIX`].
pub const MARKER_TAIL: [u8; 5] = [0x18, 0x52, 0x8f, 0x85, 0x1b];

/// The two bytes every marker starts with.
pub const MARKER_PREFIX: [u8; 2] = [0x18, 0x52];

/// The byte that closes the marker, before `61 01`.
pub const MARKER_SUFFIX: u8 = 0x1b;

/// Every lead byte seen before [`MARKER_TAIL`], in every captured payload.
pub const MARKER_LEADS: [u8; 4] = [0xa3, 0xa4, 0xa5, 0xa6];

/// Bytes in a whole marker, lead byte included.
pub const MARKER_LEN: usize = 1 + MARKER_TAIL.len();

/// Where the lead byte sits, given the lead byte. Measured on all 201 payloads:
/// `a3`/`a4` at offset 12, `a5`/`a6` at offset 8 -- so the five-byte tail that
/// follows lands at 13 or 9 respectively.
pub const fn marker_offset(lead: u8) -> Option<usize> {
    match lead {
        0xa3 | 0xa4 => Some(12),
        0xa5 | 0xa6 => Some(8),
        _ => None,
    }
}

/// A found marker: which lead byte, and where it sits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Marker {
    /// Offset of the lead byte.
    pub at: usize,
    /// The lead byte, from [`MARKER_LEADS`].
    pub lead: u8,
}

/// A payload split at its marker: head, marker, body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Template<'a> {
    /// Bytes before the marker's lead byte. Opaque.
    pub head: &'a [u8],
    /// The marker's lead byte.
    pub lead: u8,
    /// Bytes after the marker. Opaque; **not** interpreted.
    pub body: &'a [u8],
}

impl<'a> Template<'a> {
    /// Find the marker and split around it.
    ///
    /// Returns `None` for the six payload classes that carry no marker (89, 25, 29,
    /// 36, 78 and 64 bytes in this capture). Those are opaque at this layer and are
    /// deliberately not forced into the template.
    pub fn parse(buf: &'a [u8]) -> Option<Self> {
        let m = find_marker(buf)?;
        let after = m.at + MARKER_LEN;
        Some(Self {
            head: &buf[..m.at],
            lead: m.lead,
            body: &buf[after..],
        })
    }

    /// Re-emit the payload exactly as parsed.
    pub fn to_vec(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.head.len() + MARKER_LEN + self.body.len());
        out.extend_from_slice(self.head);
        out.push(self.lead);
        out.extend_from_slice(&MARKER_TAIL);
        out.extend_from_slice(self.body);
        out
    }
}

/// Locate the first marker in `buf`.
pub fn find_marker(buf: &[u8]) -> Option<Marker> {
    if buf.len() < MARKER_LEN {
        return None;
    }
    let mut at = 0usize;
    while at + MARKER_LEN <= buf.len() {
        let lead = buf[at];
        if MARKER_LEADS.contains(&lead) && buf[at + 1..at + MARKER_LEN] == MARKER_TAIL {
            return Some(Marker { at, lead });
        }
        at += 1;
    }
    None
}

/// Locate the first **general** marker: a lead byte from [`MARKER_LEADS`], then
/// `18 52`, then any two bytes, then `1b 61 01`.
///
/// This is the form the live capture supports; [`find_marker`] is the narrower one
/// that only matches the two middle bytes seen in `captures/spawn-prove.jsonl`.
pub fn find_marker_general(buf: &[u8]) -> Option<Marker> {
    const GENERAL_LEN: usize = 8; // lead + 18 52 ?? ?? 1b 61 01
    if buf.len() < GENERAL_LEN {
        return None;
    }
    let mut at = 0usize;
    while at + GENERAL_LEN <= buf.len() {
        let lead = buf[at];
        if MARKER_LEADS.contains(&lead)
            && buf[at + 1..at + 3] == MARKER_PREFIX
            && buf[at + 5] == MARKER_SUFFIX
            && buf[at + 6] == 0x61
            && buf[at + 7] == 0x01
        {
            return Some(Marker { at, lead });
        }
        at += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_a_marker_and_splits_around_it() {
        let mut buf = vec![0xaa; 8];
        buf.push(0xa6);
        buf.extend_from_slice(&MARKER_TAIL);
        buf.extend_from_slice(&[0xbb; 10]);
        let t = Template::parse(&buf).unwrap();
        assert_eq!(t.head.len(), 8);
        assert_eq!(t.lead, 0xa6);
        assert_eq!(t.body, &[0xbb; 10]);
        assert_eq!(t.to_vec(), buf);
    }

    #[test]
    fn accepts_every_measured_lead_byte() {
        for lead in MARKER_LEADS {
            let mut buf = vec![lead];
            buf.extend_from_slice(&MARKER_TAIL);
            assert_eq!(find_marker(&buf), Some(Marker { at: 0, lead }));
        }
    }

    #[test]
    fn rejects_a_near_miss_lead_byte() {
        for lead in [0xa2u8, 0xa7, 0x00] {
            let mut buf = vec![lead];
            buf.extend_from_slice(&MARKER_TAIL);
            assert!(find_marker(&buf).is_none(), "{lead:#x} does not lead a marker");
        }
    }

    #[test]
    fn the_lead_byte_predicts_the_offset() {
        assert_eq!(marker_offset(0xa3), Some(12));
        assert_eq!(marker_offset(0xa4), Some(12));
        assert_eq!(marker_offset(0xa5), Some(8));
        assert_eq!(marker_offset(0xa6), Some(8));
        assert_eq!(marker_offset(0xa2), None);
    }

    #[test]
    fn refuses_a_payload_with_no_marker() {
        assert!(Template::parse(&[0u8; 89]).is_none());
        assert!(Template::parse(&MARKER_TAIL).is_none(), "tail alone is not a marker");
    }
}
