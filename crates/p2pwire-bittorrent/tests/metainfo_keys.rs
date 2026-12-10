//! Dictionary lookups are by whole key, not by prefix.
//!
//! `lengthx` is not `length` and `namex` is not `name`. A prefix match would invent a file
//! size and a name for a torrent that declares neither, which changes both the piece count and
//! what a downloader writes to disk.

use p2pwire_bittorrent::metainfo::Torrent;

#[test]
fn a_longer_key_is_not_the_key() {
    // info: { "lengthx": 5, "namex": "x", "pieces": "" } — no length, no name.
    let buf = b"d4:infod7:lengthxi5e5:namex1:x6:pieces0:ee";
    let t = Torrent::parse(buf).expect("a well-formed torrent");
    assert_eq!(t.total_length, None, "lengthx is not length");
    assert_eq!(t.name, None, "namex is not name");
    assert_eq!(
        t.piece_count,
        Some(0),
        "pieces is empty, which is zero pieces"
    );
}

#[test]
fn the_real_keys_are_read() {
    // The same torrent with the real keys: length 5, name "x", one empty piece run.
    let buf = b"d4:infod6:lengthi5e4:name1:x6:pieces0:ee";
    let t = Torrent::parse(buf).expect("a well-formed torrent");
    assert_eq!(t.total_length, Some(5));
    assert_eq!(t.name.as_deref(), Some("x"));
    assert_eq!(t.info_span.start, 7, "`d4:info` is seven bytes");
    assert_eq!(t.info_span.end, 7 + 32, "the info dict is 32 bytes");
}
