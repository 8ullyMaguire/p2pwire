//! The pad between pieces, against an independent tree.
//!
//! BEP 52 balances a file's piece layer with the root of an **all-zero piece**, not with the zero
//! hash. The two values are both 32 bytes and both deterministic, and a file whose piece count is
//! already a power of two never touches the pad at all — which is why the mistake survives most
//! test fixtures.
//!
//! The expected roots below come from a Python tree written from BEP 52's description alone
//! (`sha256` of each 16 KiB block, pairwise `sha256(left || right)`, odd nodes paired with 32 zero
//! bytes, piece layers padded with the zero piece's root). They are the cross-check: the crate
//! and that implementation were written separately and agree on these bytes.

use p2pwire_bittorrent::v2::{merkle_root, piece_root, pieces_root};

fn unhex(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("hex");
    }
    out
}

const PIECE: usize = 32 * 1024;

fn three_pieces() -> Vec<u8> {
    // 98,204 bytes over 32 KiB pieces: three pieces, so the layer is padded to four.
    (0..PIECE * 3 - 100)
        .map(|i| ((i * 7) % 251) as u8)
        .collect()
}

#[test]
fn a_three_piece_file_balances_with_the_zero_piece() {
    let data = three_pieces();
    assert_eq!((data.len() + PIECE - 1) / PIECE, 3, "three pieces");
    let expected = unhex("97d431c1f0bc6086cb229bc79c7cc8dbb05e988250af190a941346de1e433154");
    assert_eq!(
        merkle_root(&data, PIECE),
        Some(expected),
        "the independent tree's value; the zero-hash pad gives bfce1ade..."
    );
    assert_eq!(pieces_root(&data, PIECE), Some(expected));
}

#[test]
fn a_power_of_two_piece_count_never_sees_the_pad() {
    // Four pieces: no padding, so this root cannot distinguish the two pads.
    let data = three_pieces();
    let mut four = data.clone();
    four.extend_from_slice(&[0xab; 200]);
    assert_eq!((four.len() + PIECE - 1) / PIECE, 4);
    let four_pieces = merkle_root(&four, PIECE).expect("four pieces");
    assert_ne!(four_pieces, merkle_root(&data, PIECE).unwrap());
}

#[test]
fn exactly_one_piece_has_that_piece_root() {
    let data: Vec<u8> = (0..PIECE).map(|i| (i % 256) as u8).collect();
    let expected = unhex("d59bed8525858976750c655a37dd1fca7124bf3d51099ba23ee6ee3436cde6a6");
    assert_eq!(merkle_root(&data, PIECE), Some(expected));
    assert_eq!(piece_root(&data, PIECE), expected, "one piece, one root");
}

#[test]
fn an_empty_file_has_no_root() {
    assert_eq!(merkle_root(&[], PIECE), None);
    assert_eq!(pieces_root(&[], PIECE), None);
}
