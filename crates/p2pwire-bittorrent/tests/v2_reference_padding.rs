//! BEP 52's own reference generator, used as an oracle for the case this crate got wrong.
//!
//! `fixtures/bep_0052_torrent_creator.py` is the script the BEP links to as its reference
//! generator, vendored so the numbers below can be re-derived rather than trusted: run it over
//! the bytes this test builds, with `piece_length = 65536`, and read `FileHasher.piecesv2` and
//! `.root`. Its `piece layers` entries and file root are quoted verbatim below.
//!
//! The case that matters is a file that does **not** fill a whole number of pieces. The reference
//! pads a short final piece with zero hashes to the *full piece width* (it pads to the next power
//! of two only for a file smaller than one piece), and it builds the file root over the padded
//! *piece* layer rather than over the block leaves. A tree that pads at the node level instead
//! agrees on every full piece and diverges on the tail — which is exactly the kind of bug that
//! survives a suite made only of round numbers.

use p2pwire_bittorrent::v2::{merkle_root, piece_layer};

const PIECE: usize = 65_536;
const BLOCK: usize = 16_384;

/// 3 full pieces and a 1234-byte tail.
fn content() -> Vec<u8> {
	let len = PIECE * 3 + 1234;
	(0..len).map(|i| (i % 251) as u8).collect()
}

fn hex(bytes: &[u8]) -> String {
	bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn the_piece_layer_matches_the_reference_generator() {
	let data = content();
	let layer = piece_layer(&data, PIECE);

	let expected = [
		"2d6b546231225a7132a38ab354f03e9132e4b9141da89f1784b71ab2fb34fae3",
		"347329e2865f2a179248dbb364cc0593cc7cf5fdfec22ebd59caea32bb5af9fd",
		"ae3671005fa6bccd36f40019ff344f513e7d0a3022cc1782db5b0c435282b351",
		// The short tail: padded to the full piece width, not folded as a lone node.
		"7332d9d8921c7d4aff1c7178d49284597f9ae05ff82758211a76fc62bac6d82e",
	];

	assert_eq!(layer.len(), expected.len() * 32, "one root per piece");
	for (i, want) in expected.iter().enumerate() {
		let got = hex(&layer[i * 32..(i + 1) * 32]);
		assert_eq!(&got, want, "piece {i}");
	}
}

#[test]
fn the_file_root_matches_the_reference_generator() {
	let data = content();
	let root = merkle_root(&data, PIECE).expect("a root");
	assert_eq!(
		hex(&root),
		"32ea199b9f2099630b6a489dd8c26b4dcf7713e78de8de3d68633dfc58ebec83",
		"the root is over the padded piece layer, not over the block leaves"
	);
}

#[test]
fn a_file_smaller_than_one_piece_pads_to_the_next_power_of_two_of_blocks() {
	// The reference's other branch, kept here so a fix for the tail cannot break it: a file
	// inside the first piece pads its blocks to the next power of two, not to the piece width.
	let data: Vec<u8> = (0..BLOCK + 7).map(|i| (i % 13) as u8).collect();
	let root = merkle_root(&data, PIECE).expect("a root");
	let layer = piece_layer(&data, PIECE);
	assert_eq!(layer.len(), 32, "one piece, one root");
	assert_eq!(hex(&layer), hex(&root), "for one piece the layer entry is the root");
}

#[test]
fn a_file_that_fills_whole_pieces_is_unaffected() {
	// Two exactly-full pieces: every padding rule agrees here, which is why the defect hid.
	let data: Vec<u8> = (0..PIECE * 2).map(|i| (i % 97) as u8).collect();
	let layer = piece_layer(&data, PIECE);
	assert_eq!(layer.len(), 64);
	let root = merkle_root(&data, PIECE).expect("a root");
	// The file root is the root over the two piece roots.
	let mut pair = [0u8; 64];
	pair[..32].copy_from_slice(&layer[..32]);
	pair[32..].copy_from_slice(&layer[32..]);
	assert_eq!(hex(&root), hex(&p2pwire_bittorrent::v2::sha256(&pair)));
}
