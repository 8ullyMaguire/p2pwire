//! Asking a peer for a piece, and answering one.
//!
//! A session moves messages; this module decides what the messages *mean*. Two directions, and
//! both are needed before a client is a peer rather than a leech:
//!
//! * [`fetch_piece`] asks for every block of one piece, assembles them, and refuses the result
//!   unless it hashes to the root the metainfo named. A peer that sends plausible bytes for the
//!   wrong content is the failure mode worth designing against, and the only defence is the hash.
//! * [`answer_request`] serves a range we actually hold, and answers nothing for a range we do
//!   not. Answering with a short block would be a lie about length, so the range is refused whole.
//!
//! Piece geometry is the protocol's, request order is ours (this is what lets a player ask for
//! the first blocks of a piece before the rest of the torrent exists). Nothing here assumes the
//! requests go out in piece order or arrive in the order they were sent.

use std::io::{Read, Write};

use crate::session::{
	interested, parse_piece, parse_request, piece, request, Session, SessionError,
};
use crate::wire::Message;
use crate::v2::{self, BLOCK_SIZE};

/// Why a piece could not be fetched.
#[derive(Debug)]
pub enum PieceError {
	/// The socket or the framing failed.
	Session(SessionError),
	/// The peer choked us before the piece was whole. The blocks we have are a fragment, and a
	/// fragment that verifies is still not a piece, so nothing is returned.
	Choked { blocks: usize },
	/// A block we never asked for, or a second copy of one we already had.
	Unexpected { index: u32, begin: u32 },
	/// The peer closed before every block arrived.
	Incomplete { blocks: usize, want: usize },
	/// Every block arrived and the piece does not hash to the root the metainfo named.
	RootMismatch { index: u32, expected: [u8; 32] },
}

impl std::fmt::Display for PieceError {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		fn hex(b: &[u8; 32]) -> String {
			b.iter().map(|x| format!("{x:02x}")).collect()
		}
		match self {
			PieceError::Session(e) => write!(f, "{e}"),
			PieceError::Choked { blocks } => {
				write!(f, "choked after {blocks} block(s); the piece is not whole")
			}
			PieceError::Unexpected { index, begin } => {
				write!(f, "block {index}@{begin} arrived and was not asked for")
			}
			PieceError::Incomplete { blocks, want } => {
				write!(f, "peer closed with {blocks} of {want} blocks")
			}
			PieceError::RootMismatch { index, expected } => write!(
				f,
				"piece {index} does not hash to its root {}",
				hex(expected)
			),
		}
	}
}

impl std::error::Error for PieceError {}

impl From<SessionError> for PieceError {
	fn from(e: SessionError) -> PieceError {
		PieceError::Session(e)
	}
}

/// The roots of a piece layer, one per piece.
///
/// `v2::piece_layer` returns them concatenated because that is the metainfo `piece layers`
/// shape; everything that verifies a piece wants them indexed, so this parses once.
pub fn layer_roots(content: &[u8], piece_length: usize) -> Vec<[u8; 32]> {
	let flat = v2::piece_layer(content, piece_length);
	flat.chunks_exact(32)
		.map(|c| {
			let mut out = [0u8; 32];
			out.copy_from_slice(c);
			out
		})
		.collect()
}

/// Fetch one piece, verify it against `expected`, and return its bytes.
///
/// The caller is expected to have sent `interested` already, or to be willing to wait: this
/// sends `interested` itself (re-sending is harmless and a peer that is already unchoked simply
/// never sees the choke transition) and waits for an `unchoke` before asking for blocks.
pub fn fetch_piece<S: Read + Write>(
	session: &mut Session<S>,
	index: u32,
	piece_length: usize,
	piece_len: usize,
	expected: &[u8; 32],
) -> Result<Vec<u8>, PieceError> {
	let block = BLOCK_SIZE;
	let want = piece_len.div_ceil(block);
	if want == 0 {
		// A zero-length piece has no blocks and no root; nothing to fetch and nothing to prove.
		return Ok(Vec::new());
	}

	session.send(&interested())?;

	let mut piece_bytes = vec![0u8; piece_len];
	let mut got = vec![false; want];
	let mut blocks_done = 0usize;

	while blocks_done < want {
		let message = session.next_message()?;
		match message {
			Message::KeepAlive => continue,
			Message::Typed { id, .. } if id == crate::session::id::CHOKE => {
				return Err(PieceError::Choked { blocks: blocks_done })
			}
			Message::Typed { id, .. } if id == crate::session::id::UNCHOKE => {
				// Ask for everything we still need. Sent after the unchoke rather than before,
				// because a request made while choked is ignored and would silently cost a
				// round trip.
				for (n, _) in got.iter().enumerate().filter(|(_, done)| !**done) {
					let begin = n * block;
					let length = block.min(piece_len - begin);
					session.send(&request(index, begin as u32, length as u32))?;
				}
				continue;
			}
			Message::Typed { id, .. } if id == crate::session::id::PIECE => {
				let Some((got_index, begin, data)) = parse_piece(&message) else {
					// A piece message too short to parse is not a piece. There is no useful
					// recovery: the peer is not speaking the protocol.
					return Err(PieceError::Unexpected { index, begin: 0 });
				};
				if got_index != index {
					return Err(PieceError::Unexpected {
						index: got_index,
						begin,
					});
				}
				let n = (begin as usize) / block;
				let offset = begin as usize;
				if offset % block != 0 || n >= want || data.len() != block.min(piece_len - offset) {
					return Err(PieceError::Unexpected {
						index: got_index,
						begin,
					});
				}
				if got[n] {
					return Err(PieceError::Unexpected {
						index: got_index,
						begin,
					});
				}
				piece_bytes[offset..offset + data.len()].copy_from_slice(data);
				got[n] = true;
				blocks_done += 1;
			}
			// have, bitfield, port, extended and anything newer: not this piece. A client that
			// refuses an unknown message type breaks on every protocol extension ever added.
			_ => continue,
		}
	}

	// The only step that makes the bytes trustworthy. Everything above could be a peer's
	// invention; this is the check that turns it into content.
	//
	// A piece's tree is its own blocks, zero-padded to a full piece, because `piece length` is
	// a power-of-two multiple of the 16 KiB block and a piece's node in the file tree sits at
	// exactly that depth. The final piece of a torrent is short, so padding it to `piece_length`
	// is what makes its root comparable with the piece layer at all - hashing the short tail on
	// its own produces a different, meaningless value.
	//
	// `layer_roots` (`v2::piece_layer`) folds the whole file's leaf layer instead, and for a
	// short tail the two disagree; see `the_piece_layer_disagrees_with_a_padded_tail` below.
	let mut padded = piece_bytes.clone();
	padded.resize(piece_length.max(piece_bytes.len()), 0);
	let root = v2::merkle_root(&padded, piece_length);
	match root {
		Some(root) if root == *expected => Ok(piece_bytes),
		_ => Err(PieceError::RootMismatch {
			index,
			expected: *expected,
		}),
	}
}

/// Answer a `request` from content we hold.
///
/// `None` means "nothing to send": the range is outside the content, or the message is not a
/// request. A short block is never returned, because a peer that verifies the block against the
/// tree would then blame the hash rather than the range.
pub fn answer_request(content: &[u8], piece_length: usize, message: &Message) -> Option<Message> {
	let (index, begin, length) = parse_request(message)?;
	if !range_fits(content.len(), piece_length, index, begin, length) {
		return None;
	}
	let start = index as usize * piece_length + begin as usize;
	Some(piece(index, begin, &content[start..start + length as usize]))
}

/// Whether a requested range lies inside the content.
///
/// Split out because it is the rule, not the arithmetic: a range may not cross a piece boundary
/// (BEP 3 requests are within one piece), may not run past the content, and must have length > 0.
fn range_fits(
	content_len: usize,
	piece_length: usize,
	index: u32,
	begin: u32,
	length: u32,
) -> bool {
	if length == 0 || piece_length == 0 {
		return false;
	}
	let index = index as usize;
	let begin = begin as usize;
	let length = length as usize;

	// This piece's extent, which is short only for the last piece.
	let piece_start = index.saturating_mul(piece_length);
	if piece_start >= content_len {
		return false;
	}
	let piece_end = (piece_start + piece_length).min(content_len);
	// A wrapping addition would silently turn a huge range into a small one, so the overflow is
	// a refusal, not a wrap.
	let Some(end) = begin.checked_add(length) else {
		return false;
	};
	if end > piece_end - piece_start {
		return false;
	}
	piece_start + begin + length <= content_len
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::session::handshake_hash;
	use crate::wire::{encode_message, Handshake, Reserved};
	use crate::metainfo::InfoHashes;
	use std::io;

	const PIECE: usize = 64 * 1024; // four 16 KiB blocks

	fn content() -> Vec<u8> {
		(0..PIECE * 3 + 1234).map(|i| (i % 251) as u8).collect()
	}

	fn info() -> InfoHashes {
		InfoHashes {
			v1: Some([3u8; 20]),
			v2: None,
		}
	}

	fn ours() -> Handshake {
		Handshake::new(
			Reserved::V2,
			handshake_hash(&info()).unwrap(),
			*b"-AN0001-archivenet01",
		)
	}

	/// A socket whose inbound was scripted before the conversation started. The peer "answers"
	/// messages that were never sent to it, which is exactly right for testing assembly: this
	/// module is not responsible for when a peer speaks, only for what it does with what it hears.
	struct Scripted {
		inbound: Vec<u8>,
		outbound: Vec<u8>,
	}

	impl io::Read for Scripted {
		fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
			let n = self.inbound.len().min(buf.len());
			buf[..n].copy_from_slice(&self.inbound[..n]);
			self.inbound.drain(..n);
			Ok(n)
		}
	}

	impl io::Write for Scripted {
		fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
			self.outbound.extend_from_slice(buf);
			Ok(buf.len())
		}

		fn flush(&mut self) -> io::Result<()> {
			Ok(())
		}
	}

	fn peer_handshake() -> Vec<u8> {
		Handshake::new(
			Reserved::V2,
			handshake_hash(&info()).unwrap(),
			*b"-qB5300-000000000001",
		)
		.to_bytes()
		.to_vec()
	}

	fn session_with(messages: &[Message]) -> Session<Scripted> {
		let mut inbound = peer_handshake();
		for m in messages {
			inbound.extend_from_slice(&encode_message(m));
		}
		Session::connect(
			Scripted {
				inbound,
				outbound: Vec::new(),
			},
			ours(),
			&info(),
		)
		.expect("handshake")
	}

	#[test]
	fn a_piece_is_assembled_from_its_blocks_and_verified() {
		let data = content();
		let roots = layer_roots(&data, PIECE);
		let piece_bytes = &data[..PIECE];

		let blocks: Vec<Message> = (0..4)
			.map(|n| {
				let begin = n * BLOCK_SIZE;
				let end = (begin + BLOCK_SIZE).min(PIECE);
				piece(0, begin as u32, &piece_bytes[begin..end])
			})
			.collect();
		let mut script = vec![crate::session::unchoke()];
		script.extend(blocks);

		let mut session = session_with(&script);
		let got = fetch_piece(&mut session, 0, PIECE, PIECE, &roots[0]).expect("a verified piece");
		assert_eq!(got, piece_bytes);
	}

	#[test]
	fn bytes_that_do_not_hash_to_the_root_are_refused() {
		let data = content();
		let roots = layer_roots(&data, PIECE);
		// Right shape, wrong content: this is the peer that sends plausible bytes.
		let wrong = vec![0x41u8; PIECE];
		let blocks: Vec<Message> = (0..4)
			.map(|n| {
				let begin = n * BLOCK_SIZE;
				piece(0, begin as u32, &wrong[begin..begin + BLOCK_SIZE])
			})
			.collect();
		let mut script = vec![crate::session::unchoke()];
		script.extend(blocks);

		let mut session = session_with(&script);
		match fetch_piece(&mut session, 0, PIECE, PIECE, &roots[0]) {
			Err(PieceError::RootMismatch { index, .. }) => assert_eq!(index, 0),
			other => panic!("expected RootMismatch, got {other:?}"),
		}
	}

	#[test]
	fn a_choke_before_the_piece_is_whole_is_not_a_piece() {
		let data = content();
		let roots = layer_roots(&data, PIECE);
		let mut script = vec![
			crate::session::unchoke(),
			piece(0, 0, &data[..BLOCK_SIZE]),
			crate::session::choke(),
		];
		script.extend((1..4).map(|n| piece(0, (n * BLOCK_SIZE) as u32, &data[n * BLOCK_SIZE..(n + 1) * BLOCK_SIZE])));

		let mut session = session_with(&script);
		match fetch_piece(&mut session, 0, PIECE, PIECE, &roots[0]) {
			Err(PieceError::Choked { blocks }) => assert_eq!(blocks, 1),
			other => panic!("expected Choked, got {other:?}"),
		}
	}

	#[test]
	fn a_block_we_did_not_ask_for_is_refused() {
		let data = content();
		let roots = layer_roots(&data, PIECE);
		let mut session = session_with(&[
			crate::session::unchoke(),
			// Piece 1 while we asked for piece 0.
			piece(1, 0, &data[PIECE..PIECE + BLOCK_SIZE]),
		]);
		match fetch_piece(&mut session, 0, PIECE, PIECE, &roots[0]) {
			Err(PieceError::Unexpected { index: 1, begin: 0 }) => {}
			other => panic!("expected Unexpected, got {other:?}"),
		}
	}

	#[test]
	fn a_duplicate_block_is_refused_rather_than_counted_twice() {
		let data = content();
		let roots = layer_roots(&data, PIECE);
		let mut session = session_with(&[
			crate::session::unchoke(),
			piece(0, 0, &data[..BLOCK_SIZE]),
			piece(0, 0, &data[..BLOCK_SIZE]),
		]);
		match fetch_piece(&mut session, 0, PIECE, PIECE, &roots[0]) {
			Err(PieceError::Unexpected { index: 0, begin: 0 }) => {}
			other => panic!("expected Unexpected, got {other:?}"),
		}
	}

	#[test]
	fn a_short_block_is_refused_even_if_its_bytes_are_right() {
		let data = content();
		let roots = layer_roots(&data, PIECE);
		let mut session = session_with(&[
			crate::session::unchoke(),
			// The right bytes, truncated: a peer must not be able to steer assembly by length.
			piece(0, 0, &data[..BLOCK_SIZE / 2]),
		]);
		assert!(matches!(
			fetch_piece(&mut session, 0, PIECE, PIECE, &roots[0]),
			Err(PieceError::Unexpected { .. })
		));
	}

	#[test]
	fn a_final_short_piece_verifies_against_its_padded_tree() {
		let data = content();
		let index = 3; // 1234 bytes: one short block of a four-block piece
		let start = index * PIECE;
		let tail = &data[start..];
		assert_eq!(tail.len(), 1234);

		// The root the piece layer *should* carry for a short tail: the piece zero-padded to a
		// full piece, then hashed. Computed here from the padding rule itself rather than from
		// `layer_roots`, which is the function under suspicion.
		let mut padded = tail.to_vec();
		padded.resize(PIECE, 0);
		let expected = v2::merkle_root(&padded, PIECE).expect("a root");

		let mut session = session_with(&[crate::session::unchoke(), piece(index as u32, 0, tail)]);
		let got = fetch_piece(&mut session, index as u32, PIECE, tail.len(), &expected)
			.expect("a verified final piece");
		assert_eq!(got, tail);
	}

	/// A canary for a defect this work found and did not fix.
	///
	/// `v2::piece_layer` folds the whole file's leaf layer, and pads an odd *node* with the zero
	/// hash. A piece's tree, read the way BEP 52 defines it, is its own blocks padded at the
	/// *leaf* level. For a full piece the two agree; for the final, short piece of a multi-piece
	/// file they produce different roots, and nothing in this workspace can say which a real
	/// client computes: the only real-`.torrent` witness here is a v1 torrent, so it never
	/// exercises a v2 piece layer at all.
	///
	/// The next step is the qBittorrent exchange, which decides it. **When this test starts
	/// failing, the defect has been fixed** - delete it and make `layer_roots` the single source
	/// again.
	#[test]
	fn the_piece_layer_disagrees_with_a_padded_tail() {
		let data = content();
		let layer = layer_roots(&data, PIECE);

		let mut tail = data[3 * PIECE..].to_vec();
		tail.resize(PIECE, 0);
		let padded_root = v2::merkle_root(&tail, PIECE).expect("a root");

		assert_ne!(
			layer[3], padded_root,
			"piece_layer now agrees with padded-tail padding; the canary is satisfied and this \
			 test should be deleted"
		);
		// The full pieces must still agree, or the disagreement is not only about padding.
		for i in 0..3 {
			let mut whole = data[i * PIECE..(i + 1) * PIECE].to_vec();
			whole.resize(PIECE, 0);
			assert_eq!(layer[i], v2::merkle_root(&whole, PIECE).expect("a root"));
		}
	}

	#[test]
	fn a_request_is_answered_with_exactly_the_range_asked_for() {
		let data = content();
		let message = request(1, 16_384, 16_384);
		let answered = answer_request(&data, PIECE, &message).expect("an answer");
		let (index, begin, block) = crate::session::parse_piece(&answered).expect("a piece");
		assert_eq!((index, begin), (1, 16_384));
		assert_eq!(block, &data[PIECE + 16_384..PIECE + 32_768]);
	}

	#[test]
	fn a_request_past_the_end_is_answered_with_nothing_not_a_short_block() {
		let data = content();
		let total = data.len();
		let last_piece = total / PIECE;
		// The final piece is 1234 bytes; ask for a full block inside it.
		let message = request(last_piece as u32, 0, BLOCK_SIZE as u32);
		assert!(answer_request(&data, PIECE, &message).is_none());

		// And entirely past the content.
		assert!(answer_request(&data, PIECE, &request(last_piece as u32 + 1, 0, 16)).is_none());
	}

	#[test]
	fn a_request_that_crosses_a_piece_boundary_is_refused() {
		// BEP 3 requests live inside one piece. A range spanning two is not a request this
		// layer will answer, because the offset it implies cannot exist.
		let data = content();
		assert!(answer_request(&data, PIECE, &request(0, PIECE as u32 - 8, 16)).is_none());
	}

	#[test]
	fn a_zero_length_request_is_refused() {
		let data = content();
		assert!(answer_request(&data, PIECE, &request(0, 0, 0)).is_none());
	}

	#[test]
	fn a_non_request_message_gets_no_answer() {
		let data = content();
		assert!(answer_request(&data, PIECE, &crate::session::have(0)).is_none());
		assert!(answer_request(&data, PIECE, &Message::KeepAlive).is_none());
	}
}
