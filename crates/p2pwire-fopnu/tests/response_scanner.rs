//! The response scanner's printable range, its advance, and the extension heuristic.

use p2pwire_fopnu::response::{scan_strings, ResultStrings, MAX_STRING, MIN_STRING};

fn prefixed(text: &str) -> Vec<u8> {
    let mut v = vec![text.len() as u8];
    v.extend_from_slice(text.as_bytes());
    v
}

#[test]
fn the_printable_range_is_printable_ascii() {
    // 0x7f is inside ASCII but not printable; a DELETE inside a name means the bytes are not
    // a name. 0x20 (space) is, and appears in real file names.
    assert_eq!(scan_strings(&[3, b'a', b'b', 0x7f]), Vec::new());
    assert_eq!(scan_strings(&[3, b'a', b' ', b'c']).len(), 1);
    assert_eq!(scan_strings(&[3, b'a', b'b', 0x1f]), Vec::new());
}

#[test]
fn a_scanned_string_advances_past_its_length_byte() {
    // `[3]"ab "` then 32 `z`s. Scanning from the payload's last byte would read that space
    // as a length of 32 and invent a second string out of the run of z's.
    let mut pt = vec![3u8, b'a', b'b', b' '];
    pt.extend(std::iter::repeat(b'z').take(32));
    let found = scan_strings(&pt);
    assert_eq!(found.len(), 1, "one string, not two: {:?}", found);
    assert_eq!(found[0].at, 0);
    assert_eq!(found[0].text, "ab ");
}

#[test]
fn the_length_bounds_are_three_and_one_twenty() {
    assert_eq!(MIN_STRING, 3);
    assert_eq!(MAX_STRING, 120);

    assert_eq!(scan_strings(&prefixed("ab")).len(), 0, "two is too short");
    assert_eq!(scan_strings(&prefixed("abc")).len(), 1);
    let long = "a".repeat(120);
    assert_eq!(
        scan_strings(&prefixed(&long)).len(),
        1,
        "120 is the longest"
    );
    let longer = "a".repeat(121);
    let found = scan_strings(&prefixed(&longer));
    // The scan does not re-align: refused as a 121-byte field, the buffer is then read from
    // inside the run, where 0x61 is a length of 97 and the bytes after it are printable. So a
    // long run still yields one false field — exactly why this module is documented as a
    // heuristic rather than a decode.
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].at, 1);
    assert_eq!(found[0].text.len(), 97);

    // A string that ends exactly at the buffer end is complete.
    let mut exactly = prefixed("abc");
    assert_eq!(scan_strings(&exactly).len(), 1);
    exactly.pop();
    assert_eq!(scan_strings(&exactly).len(), 0, "one byte short");
}

#[test]
fn the_file_name_is_the_first_name_with_a_known_extension() {
    let pt = [
        prefixed("notes.txt"),
        prefixed("song.MP3"),
        prefixed("clip.mkv"),
    ]
    .concat();
    let rs = ResultStrings::parse(&pt);
    // The first match wins, so the .txt is returned even though three names have extensions.
    assert_eq!(rs.likely_file_name(), Some("notes.txt"));

    // And alone, an upper-case extension is still an extension: the compare is lower-cased.
    // This one has no earlier candidate to hide behind, so it is what distinguishes the case.
    assert_eq!(
        ResultStrings::parse(&prefixed("song.MP3")).likely_file_name(),
        Some("song.MP3")
    );

    // Every extension in the table, at the end of a name.
    for ext in [".mp3", ".mp4", ".mkv", ".m4a", ".avi", ".txt", ".flac"] {
        let name = format!("x{ext}");
        assert!(
            ResultStrings::parse(&prefixed(&name)).likely_file_name() == Some(&name),
            "{ext}"
        );
    }
    // An extension has to end the name.
    assert_eq!(
        ResultStrings::parse(&prefixed("abcdef.mp3x")).likely_file_name(),
        None
    );
}
