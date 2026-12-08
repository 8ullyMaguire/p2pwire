//! The real-`.torrent` witness: a torrent file this project did not create.
//!
//! The row's remaining clause was "obtain a real `.torrent` and confirm its v1/v2 info hashes
//! reproduce". Two independent witnesses are used, because either alone could be a shared
//! mistake:
//!
//! * **The file itself.** `cachyos-desktop-linux-260809.torrent` was produced by the CachyOS
//!   project's own release tooling and downloaded from a mirror. It is 18,399 bytes, a 3.0 GiB
//!   single-file v1 torrent with 761 pieces (`ceil(3_188_850_688 / 4_194_304) = 761`, which is
//!   also a check on the shared chunker).
//! * **The published info hash.** LinuxTracker lists this exact torrent at
//!   `linuxtracker.org/torrents/ca3dfd05c8d0012216581ded3a9c916c8a47c94e/` and prints
//!   `Info hash ca3dfd05c8d0012216581ded3a9c916c8a47c94e` on the page. The hash is in the URL
//!   path too, so two places on an independent site agree with each other.
//!
//! The torrent is not committed: it is a 3 GiB ISO's metadata and belongs to CachyOS. What is
//! pinned here is the *answer*, plus the file's own framing so the test can be re-run by anyone
//! who downloads it.
//!
//! These three tests are `#[ignore]`d rather than skip-if-absent, deliberately. A test that
//! returns early when its witness is missing reports PASS, and a gate that cannot fail is not a
//! gate. Ignored shows up in every default run as an unrun test - an honest gap - and the gate
//! is the explicit `-- --ignored` run, which panics if the file is gone.

use p2pwire_bittorrent::metainfo::Torrent;

/// Where the file lives on this host. Public mirror location is
/// `https://mirror.cachyos.org/ISO/desktop/260809/cachyos-desktop-linux-260809.iso.torrent`'s
/// sibling listing; the file is not committed to this repo.
const TORRENT: &str =
    "/home/alvaro/mnt/thinkcentre/disk-important/downloads/cachyos-desktop-linux-260809.torrent";

/// The v1 info hash, as published by LinuxTracker.
const PUBLISHED_V1: &str = "ca3dfd05c8d0012216581ded3a9c916c8a47c94e";

/// SHA-1 over the info dict of a torrent file we did not write.
#[test]
#[ignore = "needs the real CachyOS .torrent on disk; run with --ignored"]
fn a_real_torrents_v1_info_hash_matches_the_published_value() {
    let bytes = std::fs::read(TORRENT).unwrap_or_else(|e| {
        panic!("cannot read {TORRENT}: {e}. This test IS the row's witness and cannot pass without the file.")
    });

    let t = Torrent::parse(&bytes).expect("a real torrent must parse");
    let hashes = t.info_hashes(&bytes);

    assert_eq!(
        hashes.v1_hex().as_deref(),
        Some(PUBLISHED_V1),
        "the v1 info hash must be SHA-1 over the info dict's ORIGINAL bytes"
    );

    // This is a v1 torrent: no `meta version`, so no v2 hash, and asking for one must not
    // silently produce SHA-256 over the same bytes.
    assert_eq!(hashes.v2_hex(), None, "a v1 torrent has no v2 hash");
}

#[test]
#[ignore = "needs the real CachyOS .torrent on disk; run with --ignored"]
fn the_real_torrents_structure_matches_what_a_client_would_see() {
    let bytes = std::fs::read(TORRENT).unwrap_or_else(|e| panic!("cannot read {TORRENT}: {e}"));
    let t = Torrent::parse(&bytes).expect("parse");

    assert_eq!(
        t.name.as_deref(),
        Some("cachyos-desktop-linux-260809.iso"),
        "the name field, which a client shows as the download name"
    );
    assert_eq!(t.total_length, Some(3_188_850_688), "2.97 GiB");
    assert_eq!(t.piece_count, Some(761), "761 * 20 = 15,220 bytes of pieces");

    // And the count agrees with the shared chunker's arithmetic: with 4 MiB pieces,
    // ceil(3_188_850_688 / 4_194_304) = 761. This is the cross-check the blocks crate could
    // not make on its own, since it needs a real torrent to make it against.
    let piece_length = t.piece_length().expect("a v1 torrent has a piece length");
    assert_eq!(piece_length, 4_194_304, "4 MiB");
    assert_eq!(
        p2pwire_blocks::Chunking::bittorrent(3_188_850_688, piece_length).count(),
        761,
        "the declared piece count must equal the arithmetic"
    );
}

#[test]
#[ignore = "needs the real CachyOS .torrent on disk; run with --ignored"]
fn the_real_torrents_pieces_field_is_exactly_one_hash_per_piece() {
    let bytes = std::fs::read(TORRENT).unwrap_or_else(|e| panic!("cannot read {TORRENT}: {e}"));
    let t = Torrent::parse(&bytes).expect("parse");

    // 761 pieces * 20 bytes = 15,220. A `pieces` field of any other length means the count
    // and the hashes disagree, which is how a malformed torrent announces itself.
    assert_eq!(
        t.pieces_len().unwrap_or(0),
        761 * 20,
        "the pieces field must be 20 bytes per piece"
    );
}
