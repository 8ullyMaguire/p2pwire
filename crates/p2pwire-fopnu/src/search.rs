//! The search query frame, measured on the wire.
//!
//! # How this was obtained
//!
//! Rows 3 and 6 of the plan were blocked on "passive instrumentation only sees
//! handshake, announce and keepalive; search frames require the GUI to be driven".
//! So the GUI was driven: one real instance spawned under the key oracle, the
//! first-run gate walked, then `ubuntu` typed into the Search tab. That produced
//! 43 outbound frames carrying `ubuntu` and, for a second query, 61 carrying
//! `mass effect`. The keyword is **in the clear** -- no hash, no obfuscation.
//!
//! # Measured layout (`captures/search-net.jsonl`)
//!
//! ```text
//!  0..4    6d 6e dd 8a          constant on every search frame
//!  4..12   8 bytes              vary per frame; constant within one query burst
//! 12      a3 | a4               lead byte. a4 inserts 6 extension bytes.
//! 12..18   a3 16 34 16 ca 2a 6a 1a
//!          a4 31 2b 5c 1c 43 07 16 34 16       <- 6 extra bytes after an a4 lead
//! +0..3   16 34 16 ca            constant
//! +4      2a 6a 1a               constant
//! +7      1 byte                 per-frame counter: 0x36 (6 of 6) or 0x3b (11 of 11)
//! +8..    the query              ASCII, in the clear
//! +0..3   23 51 06               constant
//! +3..17  14 bytes               per frame, not recovered
//! ```
//!
//! Total length is `40 + query.len()` for the `a3` form and `46 + query.len()` for
//! the `a4` form: measured 46 bytes for `ubuntu` (6 bytes), 51 for `mass effect`
//! (11), and 57 for the five `a4` frames carrying `mass effect`.
//!
//! # What is not claimed
//!
//! * The 8 bytes at `4..12` and the 14 bytes at the end are **not** interpreted.
//!   Tested and rejected as `sha3(body)`/`sha256(body)`/`sha3(key+body)`/`shake128`,
//!   first or last 14 bytes, on 40 frames -- 0 hits.
//! * The counter byte is not a length: an earlier reading of `0x36` as "6 = len of
//!   ubuntu" is wrong, because the 11-byte query carries `0x3b` (11 of 11), not
//!   `0x3b`-as-length. It is per-frame and per-connection.
//! * Only the query direction is modelled. The response frames (`dec`) were
//!   captured in the same file but their layout, and the file-name encoding in
//!   them, are not established here.

/// The four bytes every search frame starts with.
pub const SEARCH_HEAD: [u8; 4] = [0x6d, 0x6e, 0xdd, 0x8a];

/// The seven bytes that sit between the lead byte (and the 6-byte extension, when
/// the lead is `0xa4`) and the per-frame counter. Measured constant on all 104
/// captured query frames.
pub const SEARCH_MARKER: [u8; 7] = [0x16, 0x34, 0x16, 0xca, 0x2a, 0x6a, 0x1a];

/// The three constant bytes that immediately follow the query and start the
/// 19-byte tail: `23 51 06`. Measured constant on all 104 captured frames.
pub const SEARCH_FOOT: [u8; 3] = [0x23, 0x51, 0x06];

/// Bytes after [`SEARCH_FOOT`] to the end of the frame, measured 16 on every frame.
///
/// The arithmetic is worth writing down because it was got wrong twice: a 46-byte
/// frame with a 6-byte query is `21 prefix + 6 query + 3 foot + 16 tail`, and the
/// three bytes after the query are `23 51 06` -- reading `06` as a separate
/// per-frame byte rejected all 104 real frames.
pub const SEARCH_TAIL_LEN: usize = 16;

/// Bytes from the start of a frame to the first query byte, for the `a3` form.
pub const PREFIX_NO_EXT: usize = 21;

/// Bytes from the start of a frame to the first query byte, for the `a4` form:
/// the same prefix plus 6 extension bytes.
pub const PREFIX_WITH_EXT: usize = 27;

/// A parsed search query frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchQuery<'a> {
    /// Bytes 4..12, opaque.
    pub conn: [u8; 8],
    /// The lead byte: `0xa3` without extension, `0xa4` with 6 extension bytes.
    pub lead: u8,
    /// The 6 extension bytes, present only when `lead == 0xa4`. Opaque: measured
    /// `31 2b 5c` + 3 varying bytes + `07` across the 5 captured frames, so only
    /// `31 2b 5c` is constant. Empty for the `a3` form.
    pub ext: &'a [u8],
    /// The per-frame counter byte between the marker and the query.
    pub counter: u8,
    /// The keyword, ASCII, in the clear.
    pub query: &'a [u8],
    /// The 16 trailing bytes. **Not interpreted.**
    pub tail: &'a [u8],
}

impl<'a> SearchQuery<'a> {
    /// Parse a search query frame, or `None` if it is not one.
    pub fn parse(buf: &'a [u8]) -> Option<Self> {
        if buf.len() < PREFIX_NO_EXT + SEARCH_FOOT.len() + SEARCH_TAIL_LEN {
            return None;
        }
        if buf[0..4] != SEARCH_HEAD {
            return None;
        }
        let (lead, prefix) = match buf[12] {
            0xa3 => (0xa3, PREFIX_NO_EXT),
            0xa4 => (0xa4, PREFIX_WITH_EXT),
            _ => return None,
        };
        // The 7-byte marker sits immediately before the counter, in both forms.
        let marker_at = prefix - 1 - SEARCH_MARKER.len();
        if buf[marker_at..marker_at + SEARCH_MARKER.len()] != SEARCH_MARKER {
            return None;
        }
        let mut conn = [0u8; 8];
        conn.copy_from_slice(&buf[4..12]);
        // The prefix is `[0:12] conn+head`, then the 6-byte marker, then the
        // counter, so the counter sits at prefix-1 and the query starts at prefix.
        let counter = buf[prefix - 1];
        let query_end = buf.len() - SEARCH_FOOT.len() - SEARCH_TAIL_LEN;
        if query_end <= prefix {
            return None;
        }
        if buf[query_end..query_end + SEARCH_FOOT.len()] != SEARCH_FOOT {
            return None;
        }
        let ext = if lead == 0xa4 { &buf[13..19] } else { &buf[0..0] };
        Some(Self {
            conn,
            lead,
            ext,
            counter,
            query: &buf[prefix..query_end],
            tail: &buf[query_end + SEARCH_FOOT.len()..],
        })
    }

    /// Re-emit the frame byte for byte.
    pub fn to_vec(&self) -> Vec<u8> {
        let prefix = if self.lead == 0xa4 { PREFIX_WITH_EXT } else { PREFIX_NO_EXT };
        let mut out = Vec::with_capacity(prefix + self.query.len() + SEARCH_FOOT.len() + SEARCH_TAIL_LEN);
        out.extend_from_slice(&SEARCH_HEAD);
        out.extend_from_slice(&self.conn);
        out.push(self.lead);
        out.extend_from_slice(self.ext);
        out.extend_from_slice(&[0x16, 0x34, 0x16, 0xca, 0x2a, 0x6a, 0x1a, self.counter]);
        out.extend_from_slice(self.query);
        out.extend_from_slice(&SEARCH_FOOT);
        out.extend_from_slice(self.tail);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Real captured frames, straight out of captures/search-net.jsonl.
    const A3_UBUNTU: &str = "6d6edd8ac0de404355f5d4eba3163416ca2a6a1a367562756e74752351068b0527b3627c2a5764e196b9eb10e2b9";
    const A3_MASS: &str = "6d6edd8a4f4037d66f3bd239a3163416ca2a6a1a3b6d61737320656666656374235106217b68f91905e43a340efe15767c59c1";
    const A4_MASS: &str = "6d6edd8aa90789be2c48c3e5a4312b5c1c4307163416ca2a6a1a3b6d61737320656666656374235106d81f89996451bb1033149161b0dfdd31";

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn parses_a_real_a3_frame_and_keeps_the_query() {
        let f = hex(A3_UBUNTU);
        assert_eq!(f.len(), 46);
        let q = SearchQuery::parse(&f).unwrap();
        assert_eq!(q.query, b"ubuntu");
        assert_eq!(q.lead, 0xa3);
        assert_eq!(q.counter, 0x36);
        assert_eq!(q.to_vec(), f, "real a3 frame must re-emit byte for byte");
    }

    #[test]
    fn parses_real_frames_of_both_widths() {
        let a3 = hex(A3_MASS);
        let a4 = hex(A4_MASS);
        assert_eq!(a3.len(), 51, "a3 mass effect");
        assert_eq!(a4.len(), 57, "a4 mass effect is 6 longer");
        for (f, want) in [(a3, 0xa3u8), (a4, 0xa4u8)] {
            let q = SearchQuery::parse(&f).unwrap();
            assert_eq!(q.query, b"mass effect");
            assert_eq!(q.lead, want);
            assert_eq!(q.ext.len(), if want == 0xa4 { 6 } else { 0 }, "extension width");
            if want == 0xa4 {
                assert_eq!(&q.ext[0..3], &[0x31, 0x2b, 0x5c], "measured constant prefix");
            }
            assert_eq!(q.to_vec(), f, "real frame {want:#04x} must re-emit byte for byte");
        }
    }

    #[test]
    fn rejects_a_non_search_frame() {
        let mut f = hex(A3_UBUNTU);
        f[0] = 0xc5; // the c52d family
        assert!(SearchQuery::parse(&f).is_none());
        assert!(SearchQuery::parse(&[0u8; 60]).is_none());
        assert!(SearchQuery::parse(&[]).is_none());
    }

    #[test]
    fn rejects_a_frame_with_the_wrong_foot() {
        let mut f = hex(A3_UBUNTU);
        let i = f.len() - 17;
        f[i] = 0x00;
        assert!(SearchQuery::parse(&f).is_none());
    }
}
