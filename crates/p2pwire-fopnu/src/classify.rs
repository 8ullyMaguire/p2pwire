//! Message classification: which family a plaintext belongs to, and which
//! sub-class inside the `c52d` family.
//!
//! # The two-level split
//!
//! The first two bytes separate the families that have a fixed head, and **only
//! those**. Measured over the live capture's 7,617 plaintexts:
//!
//! ```text
//! c5 2d   3,226   42.4 %   connection / announce / keepalive traffic
//! 6d 6e     523    6.9 %   search (query frames start 6d 6e dd 8a)
//! 10 00     137    1.8 %   29-byte frames
//! 31 00      24    0.3 %   29-byte frames
//! other   3,707   48.7 %   3,598 distinct two-byte prefixes, none frequent
//! ```
//!
//! That last line is the important one: there are **3,602 distinct two-byte
//! prefixes** in the capture and they cover only half the traffic. So "the first two
//! bytes are the message type" is false as a general claim -- it holds for the four
//! families above and for nothing else. Most frames carry no fixed head at all,
//! which is consistent with their first bytes being a per-connection value rather
//! than a type tag.
//!
//! Inside `c52d`, the **three bytes after the `61 01` of the marker** name the
//! sub-class. Measured over the live capture's 7,617 plaintexts:
//!
//! ```text
//! 22 41 10   3,018   39.6 %   the dominant class
//! 22 30        76    1.0 %    the 41-byte "22 30" the plan already named
//! 22 30 xx    ~30    small variations on it
//! no marker  4,391   57.6 %   opaque at this layer
//! ```
//!
//! The plan's row 3 named two of 72 tokens; this adds `22 41 10` with its measured
//! count and confirms `22 30`, but **it does not name 72**. Nothing here assigns a
//! semantic name to any class -- they are named by their bytes, which is all the
//! capture supports.
//!
//! # What is not claimed
//!
//! * No class is mapped to a human name ("handshake", "keepalive", ...). The plan's
//!   exchange shapes are in `spec.md`; this module classifies bytes.
//! * 57.6 % of live plaintexts carry no marker and fall in [`Class::Opaque`]. They
//!   are not forced into a class.

/// The broad family, by the first two bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// `c5 2d` -- connection, announce and keepalive traffic.
    Connection,
    /// `6d 6e` -- search.
    Search,
    /// `10 00` -- 29-byte frames.
    Ping10,
    /// `31 00` -- 29-byte frames.
    Ping31,
    /// Anything else.
    Other([u8; 2]),
}

/// A recognised class of plaintext.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// A `c52d` frame whose marker is followed by `22 41 10`.
    Conn224110,
    /// A `c52d` frame whose marker is followed by `22 30` -- any third byte. Measured
    /// 207 in the live capture, of which 76 are exactly `22 30 22`.
    Conn2230,
    /// A `c52d` frame with a marker whose class bytes are none of the above.
    ConnOther([u8; 3]),
    /// A `6d 6e` frame that parses as a search query.
    SearchQuery,
    /// A `6d 6e` frame that does not parse as a search query.
    SearchOther,
    /// A 29-byte `10 00` / `31 00` frame.
    Ping,
    /// A `c52d` frame with no marker.
    ConnNoMarker,
    /// Anything else. Its first two bytes are recorded, but measured: 3,598 distinct
    /// prefixes share this bucket, so the bytes are **not** a type tag for these.
    Unknown([u8; 2]),
}

/// The two-byte prefix that opens the connection family.
pub const CONN_HEAD: [u8; 2] = [0xc5, 0x2d];

/// The two-byte prefix that opens the search family.
pub const SEARCH_HEAD: [u8; 2] = [0x6d, 0x6e];

/// Classify the family by the first two bytes.
pub fn family(buf: &[u8]) -> Family {
    if buf.len() < 2 {
        return Family::Other([0, 0]);
    }
    match [buf[0], buf[1]] {
        CONN_HEAD => Family::Connection,
        SEARCH_HEAD => Family::Search,
        [0x10, 0x00] => Family::Ping10,
        [0x31, 0x00] => Family::Ping31,
        other => Family::Other(other),
    }
}

/// Find the general marker and return the three class bytes that follow `61 01`.
///
/// Returns `None` when there is no marker, or when fewer than three bytes follow it.
pub fn class_bytes(buf: &[u8]) -> Option<[u8; 3]> {
    const GENERAL_LEN: usize = 8;
    if buf.len() < GENERAL_LEN {
        return None;
    }
    let mut at = 0usize;
    while at + GENERAL_LEN <= buf.len() {
        let lead = buf[at];
        if (0xa3..=0xa6).contains(&lead)
            && buf[at + 1..at + 3] == [0x18, 0x52]
            && buf[at + 5] == 0x1b
            && buf[at + 6] == 0x61
            && buf[at + 7] == 0x01
        {
            let start = at + GENERAL_LEN;
            if start + 3 > buf.len() {
                return None;
            }
            return Some([buf[start], buf[start + 1], buf[start + 2]]);
        }
        at += 1;
    }
    None
}

impl Class {
    /// Classify a whole plaintext.
    pub fn of(buf: &[u8]) -> Self {
        match family(buf) {
            Family::Connection => match class_bytes(buf) {
                Some(b) if b == [0x22, 0x41, 0x10] => Class::Conn224110,
                Some(b) if b[0] == 0x22 && b[1] == 0x30 => Class::Conn2230,
                Some(b) => Class::ConnOther(b),
                None => Class::ConnNoMarker,
            },
            Family::Search => {
                if crate::search::SearchQuery::parse(buf).is_some() {
                    Class::SearchQuery
                } else {
                    Class::SearchOther
                }
            }
            Family::Ping10 | Family::Ping31 => Class::Ping,
            Family::Other(p) => Class::Unknown(p),
        }
    }

    /// A short stable name for logs and gates.
    pub fn name(&self) -> &'static str {
        match self {
            Class::Conn224110 => "conn-22-41-10",
            Class::Conn2230 => "conn-22-30",
            Class::ConnOther(_) => "conn-other",
            Class::SearchQuery => "search-query",
            Class::SearchOther => "search-other",
            Class::Ping => "ping",
            Class::ConnNoMarker => "conn-no-marker",
            Class::Unknown(_) => "unknown",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn families_separate_on_the_first_two_bytes() {
        assert_eq!(family(&[0xc5, 0x2d, 0, 0]), Family::Connection);
        assert_eq!(family(&[0x6d, 0x6e, 0, 0]), Family::Search);
        assert_eq!(family(&[0x10, 0x00, 0, 0]), Family::Ping10);
        assert_eq!(family(&[0x31, 0x00, 0, 0]), Family::Ping31);
        assert_eq!(family(&[0xaa, 0xbb]), Family::Other([0xaa, 0xbb]));
        assert_eq!(family(&[0xc5]), Family::Other([0, 0]));
        assert_eq!(family(&[]), Family::Other([0, 0]));
    }

    fn with_marker(class: [u8; 3], tail: &[u8]) -> Vec<u8> {
        let mut b = vec![0xc5, 0x2d, 0x25, 0x10, 1, 2, 3, 4, 5, 6, 7, 8];
        b.extend_from_slice(&[0xa6, 0x18, 0x52, 0x99, 0x99, 0x1b, 0x61, 0x01]);
        b.extend_from_slice(&class);
        b.extend_from_slice(tail);
        b
    }

    #[test]
    fn finds_the_class_bytes_after_the_marker() {
        assert_eq!(class_bytes(&with_marker([0x22, 0x41, 0x10], b"")), Some([0x22, 0x41, 0x10]));
        assert_eq!(class_bytes(&with_marker([0x22, 0x30, 0x22], b"x")), Some([0x22, 0x30, 0x22]));
        // Any middle bytes are accepted: measured 83 distinct pairs.
        // The marker is at offset 12 (lead a6 at 12, 18 52 at 13-14, wildcards at
        // 15-16, 1b 61 01 at 17-19), so the wildcards are offsets 15 and 16 -- an
        // earlier version of this test wrote 13/14, which overwrote 18 52 and
        // broke the marker instead of exercising the wildcards.
        let mut b = with_marker([0x22, 0x41, 0x10], b"");
        assert_eq!((b[15], b[16]), (0x99, 0x99), "wildcards are at 15/16");
        b[15] = 0x00;
        b[16] = 0xff;
        assert_eq!(class_bytes(&b), Some([0x22, 0x41, 0x10]));
    }

    #[test]
    fn refuses_when_the_marker_is_too_close_to_the_end() {
        let mut b = vec![0xc5, 0x2d];
        b.extend_from_slice(&[0xa6, 0x18, 0x52, 0x99, 0x99, 0x1b, 0x61, 0x01]);
        // Marked but no three class bytes follow.
        assert_eq!(class_bytes(&b), None);
    }

    #[test]
    fn classifies_the_two_named_connection_classes() {
        assert_eq!(Class::of(&with_marker([0x22, 0x41, 0x10], b"")), Class::Conn224110);
        assert_eq!(Class::of(&with_marker([0x22, 0x30, 0x22], b"")), Class::Conn2230);
        assert_eq!(
            Class::of(&with_marker([0x22, 0x30, 0x99], b"")),
            Class::Conn2230,
            "22 30 with any third byte is the same class"
        );
        assert_eq!(
            Class::of(&with_marker([0x22, 0x3f, 0x01], b"")),
            Class::ConnOther([0x22, 0x3f, 0x01])
        );
    }

    #[test]
    fn a_connection_frame_with_no_marker_is_opaque() {
        assert_eq!(Class::of(&[0xc5, 0x2d, 0, 1, 2, 3]), Class::ConnNoMarker);
        assert_eq!(Class::ConnNoMarker.name(), "conn-no-marker");
    }

    /// The accepted lead range must span a3..=a6. The live capture only uses a3/a4,
    /// so a narrowing to a3..=a5 is invisible in that data -- this test pins it
    /// directly, which is what the mutation run said was missing.
    #[test]
    fn every_lead_byte_a3_to_a6_is_accepted() {
        for lead in 0xa3u8..=0xa6 {
            let mut b = vec![0xc5, 0x2d, 0x25, 0x10];
            b.extend_from_slice(&[lead, 0x18, 0x52, 0x99, 0x99, 0x1b, 0x61, 0x01]);
            b.extend_from_slice(&[0x22, 0x41, 0x10]);
            assert_eq!(class_bytes(&b), Some([0x22, 0x41, 0x10]), "lead {lead:#04x} rejected");
        }
        // And one outside the range is refused.
        let mut b = vec![0xc5, 0x2d];
        b.extend_from_slice(&[0xa7, 0x18, 0x52, 0x99, 0x99, 0x1b, 0x61, 0x01]);
        b.extend_from_slice(&[0x22, 0x41, 0x10]);
        assert_eq!(class_bytes(&b), None, "0xa7 must not lead a marker");
    }

    #[test]
    fn a_29_byte_ping_is_recognised() {
        let mut b = vec![0x10, 0x00];
        b.resize(29, 0);
        assert_eq!(Class::of(&b), Class::Ping);
    }
}
