//! BEP 10 extension handshake and BEP 9 metadata exchange.
//!
//! The tests that matter most here are the ones about *direction*: the `m` map is
//! name -> id, and ids are per-peer. Both are the kind of thing that appears correct
//! in a round-trip test against yourself and fails against a real peer.

use p2pwire_bittorrent::extension::{
    assemble_metadata, metadata_pieces, AssembleError, ExtError, ExtensionHandshake,
    MetadataError, MetadataMsg, METADATA_PIECE,
};
use p2pwire_bittorrent::{encode, Value};

/// A deterministic blob of exactly `len` bytes.
///
/// Built by generating then truncating, so the length is the generator's problem and
/// a fixture can only fail for a reason under test.
fn blob(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// Metadata whose SHA-1 is a known value: build the blob, then report the hash the
/// crate computes, so the test asserts assembly rather than hashing.
fn metadata_and_hash(len: usize) -> (Vec<u8>, [u8; 20]) {
    let b = blob(len);
    let h = p2pwire_bittorrent::sha1(&b);
    (b, h)
}

// ---------------------------------------------------------------------------
// The `m` map is name -> id
// ---------------------------------------------------------------------------

#[test]
fn the_extension_map_maps_name_to_the_peer_assigned_id() {
    let h = ExtensionHandshake::parse(b"d1:md11:ut_metadatai3eee").unwrap();
    assert_eq!(h.id_for("ut_metadata"), Some(3), "the peer assigned id 3");
    // The wrong direction, which is the common bug, would look like this:
    assert_eq!(h.id_for("3"), None, "ids are values, not keys");
}

#[test]
fn a_handshake_round_trips_and_keeps_its_ids() {
    let h = ExtensionHandshake::local(&[("ut_metadata", 1), ("ut_pex", 2)], Some(20000));
    let bytes = h.encode();
    let back = ExtensionHandshake::parse(&bytes).unwrap();
    assert_eq!(back.id_for("ut_metadata"), Some(1));
    assert_eq!(back.id_for("ut_pex"), Some(2));
    assert_eq!(back.metadata_size, Some(20000));
}

#[test]
fn the_same_extension_can_have_a_different_id_per_peer() {
    // Nothing about `ut_metadata` pins its id. A client that caches "ut_metadata = 1"
    // globally will send on the wrong channel to the second peer.
    let a = ExtensionHandshake::parse(b"d1:md11:ut_metadatai1eee").unwrap();
    let b = ExtensionHandshake::parse(b"d1:md11:ut_metadatai7eee").unwrap();
    assert_eq!(a.id_for("ut_metadata"), Some(1));
    assert_eq!(b.id_for("ut_metadata"), Some(7));
    assert_ne!(a.id_for("ut_metadata"), b.id_for("ut_metadata"));
}

#[test]
fn listen_port_and_client_name_are_read() {
    // Built by the encoder, not counted by hand: "qBittorrent" is 11 bytes and the
    // string-length prefix is exactly the arithmetic a hand-built fixture gets wrong.
    let bytes = encode(&Value::Dict(vec![
        (
            b"m".to_vec(),
            Value::Dict(vec![(b"ut_metadata".to_vec(), Value::Int(1))]),
        ),
        (b"p".to_vec(), Value::Int(6881)),
        (b"v".to_vec(), Value::Bytes(b"qBittorrent".to_vec())),
    ]));
    let h = ExtensionHandshake::parse(&bytes).unwrap();
    assert_eq!(h.listen_port, Some(6881));
    assert_eq!(h.client.as_deref(), Some("qBittorrent"));
}

#[test]
fn an_id_that_does_not_fit_in_a_byte_is_refused() {
    assert_eq!(
        ExtensionHandshake::parse(b"d1:md11:ut_metadatai300eee"),
        Err(ExtError::IdOutOfRange(300))
    );
}

#[test]
fn a_handshake_that_is_not_a_dict_is_refused() {
    assert_eq!(ExtensionHandshake::parse(b"le"), Err(ExtError::NotADict));
    assert_eq!(ExtensionHandshake::parse(b"i5e"), Err(ExtError::NotADict));
}

#[test]
fn a_peer_that_advertises_no_extensions_yields_no_ids() {
    let h = ExtensionHandshake::parse(b"de").unwrap();
    assert_eq!(h.id_for("ut_metadata"), None);
    assert_eq!(h.metadata_size, None);
}

#[test]
fn an_absent_extension_is_distinguishable_from_id_zero() {
    // id 0 is the extension handshake itself and is never a valid assigned id, but
    // the point is that `None` and `Some(0)` must not collapse.
    let h = ExtensionHandshake::parse(b"d1:md11:ut_metadatai0eee").unwrap();
    assert_eq!(h.id_for("ut_metadata"), Some(0));
    assert_eq!(h.id_for("ut_pex"), None);
    assert_ne!(h.id_for("ut_metadata"), h.id_for("ut_pex"));
}

// ---------------------------------------------------------------------------
// BEP 9 metadata messages
// ---------------------------------------------------------------------------

#[test]
fn a_metadata_request_is_msg_type_zero() {
    let m = MetadataMsg::Request { piece: 2 };
    let bytes = m.encode();
    assert_eq!(bytes, b"d8:msg_typei0e5:piecei2ee");
    let (back, used) = MetadataMsg::parse(&bytes).unwrap();
    assert_eq!(back, m);
    assert_eq!(used, bytes.len());
}

#[test]
fn a_metadata_reply_is_msg_type_one_and_carries_the_piece_after_the_header() {
    let header = MetadataMsg::Data {
        piece: 1,
        total_size: 20000,
    }
    .encode();
    let mut payload = header.clone();
    let piece_bytes = vec![0xabu8; 3616]; // 20000 - 16384
    payload.extend_from_slice(&piece_bytes);

    let (piece, total, data) = MetadataMsg::split_data(&payload).unwrap();
    assert_eq!(piece, 1);
    assert_eq!(total, 20000);
    assert_eq!(data, &piece_bytes[..], "the piece follows the bencoded header");

    // The header boundary must be reported, not assumed to be the whole payload.
    let (msg, used) = MetadataMsg::parse(&payload).unwrap();
    assert_eq!(msg, MetadataMsg::Data { piece: 1, total_size: 20000 });
    assert_eq!(used, header.len());
}

#[test]
fn a_reject_is_msg_type_two() {
    let m = MetadataMsg::Reject { piece: 0 };
    let bytes = m.encode();
    assert_eq!(bytes, b"d8:msg_typei2e5:piecei0ee");
    assert_eq!(MetadataMsg::parse(&bytes).unwrap().0, m);
}

#[test]
fn an_unknown_msg_type_is_refused() {
    let bytes = encode(&Value::Dict(vec![
        (b"msg_type".to_vec(), Value::Int(9)),
        (b"piece".to_vec(), Value::Int(0)),
    ]));
    assert_eq!(
        MetadataMsg::parse(&bytes),
        Err(MetadataError::UnknownMsgType(9))
    );
}

#[test]
fn a_metadata_message_without_a_piece_is_refused() {
    let bytes = encode(&Value::Dict(vec![(b"msg_type".to_vec(), Value::Int(0))]));
    assert_eq!(MetadataMsg::parse(&bytes), Err(MetadataError::MissingPiece));
}

#[test]
fn metadata_piece_count_has_no_trailing_empty_piece() {
    // This is where BEP 9 differs from eD2K: an exact multiple of the piece size
    // yields exactly that many pieces, and a zero-length trailing piece would carry
    // nothing to hash.
    assert_eq!(metadata_pieces(0), 0);
    assert_eq!(metadata_pieces(1), 1);
    assert_eq!(metadata_pieces(METADATA_PIECE - 1), 1);
    assert_eq!(metadata_pieces(METADATA_PIECE), 1, "exact multiple is 1, not 2");
    assert_eq!(metadata_pieces(METADATA_PIECE + 1), 2);
    assert_eq!(metadata_pieces(2 * METADATA_PIECE), 2, "exact multiple is 2, not 3");
}

// ---------------------------------------------------------------------------
// Assembly and the check that makes it safe
// ---------------------------------------------------------------------------

#[test]
fn assembled_metadata_that_matches_the_info_hash_is_accepted() {
    let (info, hash) = metadata_and_hash(20000);
    let pieces = vec![info[..METADATA_PIECE].to_vec(), info[METADATA_PIECE..].to_vec()];
    let got = assemble_metadata(&pieces, 20000, hash).expect("must assemble");
    assert_eq!(got, info);
    assert_eq!(got.len(), 20000);
}

#[test]
fn metadata_that_does_not_match_the_info_hash_is_refused() {
    // The whole point: a peer can hand over any torrent's info dict, and without
    // this check the client believes it is the one it asked for.
    let (info, hash) = metadata_and_hash(20000);
    let mut wrong = info.clone();
    wrong[100] ^= 0xff;
    let pieces = vec![wrong[..METADATA_PIECE].to_vec(), wrong[METADATA_PIECE..].to_vec()];
    assert_eq!(
        assemble_metadata(&pieces, 20000, hash),
        Err(AssembleError::HashMismatch),
        "tampered metadata must not be accepted as the torrent we asked for"
    );
}

#[test]
fn metadata_with_a_short_middle_piece_is_refused_with_its_index() {
    // A short middle piece is a hole. Naming the index is what lets a client
    // re-request exactly that piece instead of restarting the metadata download.
    let (info, hash) = metadata_and_hash(3 * METADATA_PIECE);
    let pieces = vec![
        info[..METADATA_PIECE].to_vec(),
        info[METADATA_PIECE..METADATA_PIECE + 100].to_vec(), // short
        info[2 * METADATA_PIECE..].to_vec(),
    ];
    assert_eq!(
        assemble_metadata(&pieces, 3 * METADATA_PIECE, hash),
        Err(AssembleError::ShortPiece {
            index: 1,
            len: 100
        })
    );
}

#[test]
fn a_missing_piece_is_named_as_a_count_error() {
    let (info, hash) = metadata_and_hash(20000);
    let pieces = vec![info[..METADATA_PIECE].to_vec()];
    assert_eq!(
        assemble_metadata(&pieces, 20000, hash),
        Err(AssembleError::PieceCount { got: 1, want: 2 })
    );
}

#[test]
fn an_extra_piece_is_named_as_a_count_error() {
    let (info, hash) = metadata_and_hash(20000);
    let pieces = vec![
        info[..METADATA_PIECE].to_vec(),
        info[METADATA_PIECE..].to_vec(),
        vec![0u8; 10],
    ];
    assert_eq!(
        assemble_metadata(&pieces, 20000, hash),
        Err(AssembleError::PieceCount { got: 3, want: 2 })
    );
}

#[test]
fn a_last_piece_that_overshoots_the_declared_size_is_named() {
    // The last piece is allowed to be short, but the total must still be exactly
    // total_size. A last piece that is too LONG passes the short-piece check and must
    // be caught by the length check instead.
    let (info, hash) = metadata_and_hash(20000);
    let mut last = info[METADATA_PIECE..].to_vec();
    last.push(0xff);
    let pieces = vec![info[..METADATA_PIECE].to_vec(), last];
    assert_eq!(
        assemble_metadata(&pieces, 20000, hash),
        Err(AssembleError::WrongLength { got: 20001, want: 20000 })
    );
}

#[test]
fn a_single_piece_metadata_blob_works() {
    let (info, hash) = metadata_and_hash(5000);
    let pieces = vec![info.clone()];
    assert!(assemble_metadata(&pieces, 5000, hash).is_ok_and(|got| got == info));
}

#[test]
fn an_empty_metadata_blob_assembles_to_empty() {
    // metadata_pieces(0) == 0, so zero pieces must be a valid (empty) blob.
    assert_eq!(
        assemble_metadata(&[], 0, p2pwire_bittorrent::sha1(&[])),
        Ok(Vec::new())
    );
}

#[test]
fn the_metadata_piece_is_sixteen_kibibytes_not_a_rounder_number() {
    use p2pwire_bittorrent::extension::metadata_pieces;
    assert_eq!(metadata_pieces(1), 1);
    assert_eq!(metadata_pieces(16383), 1);
    assert_eq!(metadata_pieces(16384), 1, "an exact multiple is exactly one piece");
    assert_eq!(metadata_pieces(16385), 2, "one byte over starts the second piece");
}

#[test]
fn a_negative_piece_index_is_out_of_range() {
    use p2pwire_bittorrent::extension::{MetadataError, MetadataMsg};
    let payload = b"d8:msg_typei1e5:piecei-1e10:total_sizei100ee";
    let e = MetadataMsg::parse(payload).expect_err("a negative piece cannot be a piece");
    assert!(matches!(e, MetadataError::PieceOutOfRange(-1)), "{e:?}");
}
