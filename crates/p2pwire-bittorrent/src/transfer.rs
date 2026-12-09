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
use crate::v2::{self, BLOCK_SIZE};
use crate::wire::Message;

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
                return Err(PieceError::Choked {
                    blocks: blocks_done,
                })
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
    // invention; this is the check that turns it into content. The rule itself lives in `v2`, so
    // the verifier and the metainfo builder cannot drift apart: a short final piece is padded to
    // the full piece width with zero *leaf hashes*, and both compute exactly that.
    let root = v2::piece_root(&piece_bytes, piece_length);
    if root == *expected {
        Ok(piece_bytes)
    } else {
        Err(PieceError::RootMismatch {
            index,
            expected: *expected,
        })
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
    Some(piece(
        index,
        begin,
        &content[start..start + length as usize],
    ))
}

/// Whether a requested range lies inside the content.
///
/// This is the rule, not the arithmetic, and it is kept to the checks that can be observed:
///
/// * a range may not cross a piece boundary (BEP 3 requests are within one piece) — the bound is
///   this piece's extent, so crossing is refused by the same comparison;
/// * may not run past the content — that falls out of the same extent for the last, short piece;
/// * must have length > 0.
///
/// Two checks that used to sit here were removed as dead: a `piece_length == 0` guard the extent
/// arithmetic already refuses, and a final `piece_start + begin + length <= content_len` that the
/// extent comparison already implied. A redundant check is indistinguishable from an absent one
/// under mutation, so keeping them would have hidden which rule actually holds the line.
///
/// The addition is done in `u32`, where the overflow lives: a wrapping request must not become a
/// small one. In `usize` the same sum cannot overflow at all, so the check would have been dead.
fn range_fits(
    content_len: usize,
    piece_length: usize,
    index: u32,
    begin: u32,
    length: u32,
) -> bool {
    if length == 0 {
        return false;
    }
    let piece_start = (index as usize).saturating_mul(piece_length);
    if piece_start >= content_len {
        return false;
    }
    // This piece's extent, which is short only for the last piece.
    let piece_end = piece_start.saturating_add(piece_length).min(content_len);
    let Some(end) = begin.checked_add(length) else {
        return false;
    };
    end as usize <= piece_end - piece_start
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metainfo::InfoHashes;
    use crate::session::handshake_hash;
    use crate::wire::{encode_message, Handshake, Reserved};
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
        script.extend((1..4).map(|n| {
            piece(
                0,
                (n * BLOCK_SIZE) as u32,
                &data[n * BLOCK_SIZE..(n + 1) * BLOCK_SIZE],
            )
        }));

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
    fn a_final_short_piece_verifies_against_the_layer() {
        let data = content();
        let roots = layer_roots(&data, PIECE);
        let index = 3; // 1234 bytes: one short block of a four-block piece
        let tail = &data[index * PIECE..];
        assert_eq!(tail.len(), 1234);

        let mut session = session_with(&[crate::session::unchoke(), piece(index as u32, 0, tail)]);
        let got = fetch_piece(&mut session, index as u32, PIECE, tail.len(), &roots[index])
            .expect("a verified final piece");
        assert_eq!(got, tail);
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

    /// The requests a session has sent, read back out of the scripted socket: each message is a
    /// 4-byte big-endian length, then the body. Only `request` (id 6) is decoded.
    fn sent_requests(out: &[u8]) -> Vec<(u32, u32, u32)> {
        // The stream opens with our handshake (68 bytes), not with a length prefix.
        let mut at = if out.first() == Some(&19) { 68 } else { 0 };
        let mut got = Vec::new();
        while at + 4 <= out.len() {
            let len = u32::from_be_bytes([out[at], out[at + 1], out[at + 2], out[at + 3]]) as usize;
            let body = &out[at + 4..at + 4 + len];
            if body.len() == 13 && body[0] == 6 {
                got.push((
                    u32::from_be_bytes([body[1], body[2], body[3], body[4]]),
                    u32::from_be_bytes([body[5], body[6], body[7], body[8]]),
                    u32::from_be_bytes([body[9], body[10], body[11], body[12]]),
                ));
            }
            at += 4 + len;
        }
        got
    }

    #[test]
    fn a_zero_length_piece_fetches_nothing_and_asks_for_nothing() {
        // A zero-length piece has no blocks and no root: nothing to fetch, nothing to prove — and
        // no message worth sending.
        let mut session = session_with(&[]);
        let got = fetch_piece(&mut session, 7, PIECE, 0, &[0u8; 32]).expect("nothing to fetch");
        assert!(got.is_empty());
        assert!(
            sent_requests(&session.into_inner().outbound).is_empty(),
            "not even interested"
        );
    }

    #[test]
    fn a_short_last_block_is_asked_for_at_its_real_length() {
        // Three full blocks and a short one: asking for a full block there is a request the peer
        // must refuse, and the piece would stall.
        let piece_len = 4 * BLOCK_SIZE - 100;
        let bytes: Vec<u8> = (0..piece_len).map(|i| (i % 97) as u8).collect();
        let root = v2::piece_root(&bytes, PIECE);
        let mut script = vec![crate::session::unchoke()];
        for n in 0..4 {
            let begin = n * BLOCK_SIZE;
            let end = (begin + BLOCK_SIZE).min(piece_len);
            script.push(piece(0, begin as u32, &bytes[begin..end]));
        }
        let mut session = session_with(&script);
        let got = fetch_piece(&mut session, 0, PIECE, piece_len, &root).expect("a verified piece");
        assert_eq!(got, bytes);
        let reqs = sent_requests(&session.into_inner().outbound);
        assert_eq!(reqs.len(), 4);
        assert_eq!(reqs[0].2, BLOCK_SIZE as u32);
        assert_eq!(
            reqs[3].2,
            (BLOCK_SIZE - 100) as u32,
            "the short block's real length"
        );
    }

    #[test]
    fn a_second_unchoke_asks_only_for_what_is_still_missing() {
        // Re-asking for blocks already held wastes the round trip the first request bought.
        let data = content();
        let roots = layer_roots(&data, PIECE);
        let mut script = vec![
            crate::session::unchoke(),
            piece(0, 0, &data[..BLOCK_SIZE]),
            piece(0, BLOCK_SIZE as u32, &data[BLOCK_SIZE..2 * BLOCK_SIZE]),
            crate::session::unchoke(),
            piece(
                0,
                (2 * BLOCK_SIZE) as u32,
                &data[2 * BLOCK_SIZE..3 * BLOCK_SIZE],
            ),
            piece(0, (3 * BLOCK_SIZE) as u32, &data[3 * BLOCK_SIZE..PIECE]),
        ];
        script.truncate(6);
        let mut session = session_with(&script);
        let got = fetch_piece(&mut session, 0, PIECE, PIECE, &roots[0]).expect("a verified piece");
        assert_eq!(got, &data[..PIECE]);
        let reqs = sent_requests(&session.into_inner().outbound);
        // The first unchoke asks for all four (nothing is held yet); the second only for the two
        // still missing. Six in total: eight would be re-asking, four would be asking for what is
        // already here.
        assert_eq!(reqs.len(), 6);
        let first: Vec<u32> = reqs[..4].iter().map(|r| r.1).collect();
        assert_eq!(
            first,
            vec![
                0,
                BLOCK_SIZE as u32,
                (2 * BLOCK_SIZE) as u32,
                (3 * BLOCK_SIZE) as u32
            ]
        );
        let second: Vec<u32> = reqs[4..].iter().map(|r| r.1).collect();
        assert_eq!(
            second,
            vec![(2 * BLOCK_SIZE) as u32, (3 * BLOCK_SIZE) as u32]
        );
    }

    #[test]
    fn an_unaligned_block_is_refused() {
        let data = content();
        let roots = layer_roots(&data, PIECE);
        let mut session = session_with(&[
            crate::session::unchoke(),
            piece(0, 100, &data[100..100 + BLOCK_SIZE]),
        ]);
        assert!(matches!(
            fetch_piece(&mut session, 0, PIECE, PIECE, &roots[0]),
            Err(PieceError::Unexpected { begin: 100, .. })
        ));
    }

    #[test]
    fn a_range_ending_exactly_at_the_content_end_is_served() {
        // The boundary is inclusive: the last 1234 bytes are content, not past it.
        let data = content();
        let last_piece = data.len() / PIECE;
        let tail = data.len() - last_piece * PIECE;
        let answered = answer_request(&data, PIECE, &request(last_piece as u32, 0, tail as u32))
            .expect("the last range is inside the file");
        let (_, _, block) = crate::session::parse_piece(&answered).expect("a piece");
        assert_eq!(block.len(), tail);
        assert_eq!(block, &data[last_piece * PIECE..]);
    }

    #[test]
    fn a_range_crossing_the_boundary_of_a_later_piece_is_refused() {
        // The existing crossing test is at index 0, where the piece's extent starts at zero and a
        // relative and an absolute comparison are the same number. At index 1 they differ.
        let data = content();
        // The whole of piece 1 is legal; four bytes more than it is not.
        assert!(answer_request(&data, PIECE, &request(1, 0, PIECE as u32)).is_some());
        assert!(answer_request(&data, PIECE, &request(1, PIECE as u32 - 4, 8)).is_none());
        assert!(answer_request(&data, PIECE, &request(2, PIECE as u32 - 1, 2)).is_none());
    }

    #[test]
    fn a_range_past_the_last_pieces_extent_is_refused() {
        // Within the piece's nominal width but past the short final piece: only the extent, not the
        // piece length, can refuse this.
        let data = content();
        let last_piece = data.len() / PIECE;
        let tail = data.len() - last_piece * PIECE;
        assert!(
            answer_request(&data, PIECE, &request(last_piece as u32, tail as u32, 1)).is_none()
        );
    }

    #[test]
    fn a_wrapping_range_is_refused_rather_than_read_as_small() {
        // begin + length overflows u32: read as zero it would look like an empty range at the
        // start of the piece.
        let data = content();
        assert!(answer_request(&data, PIECE, &request(0, u32::MAX, 2)).is_none());
        assert!(answer_request(&data, PIECE, &request(0, u32::MAX - 1, 2)).is_none());
    }

    #[test]
    fn a_zero_piece_length_is_refused_by_the_extent_arithmetic() {
        // No guard for this any more: with piece_length 0 the piece's extent is 0 and no positive
        // range fits in it.
        let data = content();
        assert!(answer_request(&data, 0, &request(0, 0, 1)).is_none());
        assert!(answer_request(&data, 0, &request(3, 0, 1)).is_none());
    }
}
