//! The two scanners: the narrow one from the capture and the general one the live peer needs.
//!
//! The narrow marker is a lead byte and four fixed bytes, so all four must match — three is not
//! enough. The general marker is a lead, `18 52`, two wildcards, `1b 61 01`, eight bytes in all,
//! and every fixed byte of it is load-bearing.

use p2pwire_fopnu::template::{find_marker, find_marker_general, Marker, MARKER_TAIL};

#[test]
fn the_narrow_marker_needs_all_four_tail_bytes() {
    let mut ok = vec![0xaa; 6];
    ok.push(0xa6);
    ok.extend_from_slice(&MARKER_TAIL);
    assert_eq!(find_marker(&ok), Some(Marker { at: 6, lead: 0xa6 }));

    // The same buffer with the last tail byte wrong: three of four is a coincidence, not a
    // marker.
    let mut bad = ok.clone();
    *bad.last_mut().unwrap() = 0x1c;
    assert_eq!(find_marker(&bad), None);

    let mut bad = ok.clone();
    bad[7] = 0x00;
    assert_eq!(
        find_marker(&bad),
        None,
        "the first tail byte after the lead"
    );
}

#[test]
fn a_buffer_that_is_exactly_a_marker_is_searched() {
    let mut buf = vec![0xa3];
    buf.extend_from_slice(&MARKER_TAIL);
    assert_eq!(buf.len(), 6);
    assert_eq!(find_marker(&buf), Some(Marker { at: 0, lead: 0xa3 }));
}

#[test]
fn the_general_marker_is_eight_bytes_with_two_wildcards() {
    // lead, 18 52, ?? ??, 1b 61 01
    let general = |lead: u8, w1: u8, w2: u8| {
        let mut v = vec![0xee, 0xee, lead, 0x18, 0x52, w1, w2, 0x1b, 0x61, 0x01];
        v.truncate(v.len());
        v
    };
    let buf = general(0xa5, 0x11, 0x22);
    assert_eq!(
        find_marker_general(&buf),
        Some(Marker { at: 2, lead: 0xa5 })
    );

    for (what, mut b) in [
        ("a wrong prefix", general(0xa5, 0x11, 0x22)),
        ("a wrong suffix", general(0xa5, 0x11, 0x22)),
        ("a wrong final byte", general(0xa5, 0x11, 0x22)),
        ("a lead outside the table", general(0xa7, 0x11, 0x22)),
    ] {
        match what {
            "a wrong prefix" => b[4] = 0x53,
            "a wrong suffix" => b[7] = 0x1a,
            "a wrong final byte" => b[9] = 0x02,
            _ => {}
        }
        assert_eq!(find_marker_general(&b), None, "{what}");
    }
}

#[test]
fn a_general_marker_needs_its_last_byte() {
    // Seven bytes is not enough to hold one, even with every fixed byte right.
    let seven = [0xa5, 0x18, 0x52, 0x00, 0x00, 0x1b, 0x61];
    assert_eq!(find_marker_general(&seven), None);
    let eight = [0xa5, 0x18, 0x52, 0x00, 0x00, 0x1b, 0x61, 0x01];
    assert_eq!(
        find_marker_general(&eight),
        Some(Marker { at: 0, lead: 0xa5 })
    );
}

#[test]
fn the_two_scanners_disagree_where_the_capture_and_the_live_peer_do() {
    // A general marker whose middle two bytes are not the captured `8f 85` is invisible to the
    // narrow scanner and visible to the general one.
    let buf = [0x00, 0xa6, 0x18, 0x52, 0x77, 0x88, 0x1b, 0x61, 0x01];
    assert_eq!(find_marker(&buf), None);
    assert_eq!(
        find_marker_general(&buf),
        Some(Marker { at: 1, lead: 0xa6 })
    );
}
