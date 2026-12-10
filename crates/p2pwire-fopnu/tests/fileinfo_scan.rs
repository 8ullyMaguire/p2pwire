//! Three shapes the measured frame does not contain, and what the scanner must do with them.
//!
//! The 480-byte capture has back-to-back records, one folder, and a `z1` separator, so it
//! says nothing about: whether the scan restarts at the byte after a record or one byte into
//! it, what happens when the second copy of the name is the frame's last record, and what a
//! folder whose name itself ends in a bare `1` becomes.

use p2pwire_fopnu::fileinfo::{parse_file_info, tagged_strings};

fn rec(s: &[u8]) -> Vec<u8> {
    let mut v = vec![0x41, s.len() as u8];
    v.extend_from_slice(s);
    v
}

#[test]
fn the_scan_restarts_after_the_record_not_inside_it() {
    // `xA` is a legal record, and the byte after it happens to be 'A' with a plausible
    // length in front of it. A scanner that resumes one byte into the record reads
    // [A][33][...] and invents a second string that no record ever carried.
    let mut buf = rec(b"xA");
    buf.push(0x21); // 33, printable, and only reachable as a length from inside `xA`
    buf.extend_from_slice(&[b'y'; 33]);
    let got = tagged_strings(&buf);
    assert_eq!(got.len(), 1, "one record, not two: {got:?}");
    assert_eq!(got[0].value, b"xA");
}

#[test]
fn a_second_name_with_nothing_after_it_carries_no_user() {
    // The name appears twice -- the folder-hash record and the peer's record -- and there is
    // no record after the second one, so there is no user. Indexing past the last record
    // panics rather than returning None.
    let mut buf = rec(b"trackz1");
    buf.extend_from_slice(&rec(b"song.mp3"));
    buf.extend_from_slice(&rec(b"song.mp3"));
    let info = parse_file_info(&buf, b"song.mp3").expect("two copies of the name");
    assert_eq!(info.folder, b"track");
    assert_eq!(info.name, b"song.mp3");
    assert_eq!(info.user, None, "the frame ended after the second name");
}

#[test]
fn a_folder_ending_in_a_bare_one_loses_it() {
    // The measured frame's separator was `z1`; the `1` on its own is the other form, and a
    // folder genuinely named "track 1" is the input that separates the two branches.
    let mut buf = rec(b"track 1");
    buf.extend_from_slice(&rec(b"song.mp3"));
    buf.extend_from_slice(&rec(b"track"));
    buf.extend_from_slice(&rec(b"song.mp3"));
    buf.extend_from_slice(&rec(b"someone"));
    let info = parse_file_info(&buf, b"song.mp3").expect("parses");
    assert_eq!(
        info.folder, b"track ",
        "a single trailing 1 is the separator"
    );
    assert_eq!(info.user_str(), Some("someone"));
}
