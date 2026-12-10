//! The inclusive tops of both extension ranges, and the handshake's listen-port key.

use p2pwire_bittorrent::extension::{ExtensionHandshake, MetadataError, MetadataMsg};
use p2pwire_bittorrent::ExtError;

#[test]
fn an_extension_id_of_255_is_legal() {
    let payload = b"d1:md11:ut_metadatai255eee";
    let h = ExtensionHandshake::parse(payload).expect("255 fits in a u8");
    assert_eq!(h.id_for("ut_metadata"), Some(255));

    let too_big = b"d1:md11:ut_metadatai256eee";
    assert_eq!(
        ExtensionHandshake::parse(too_big),
        Err(ExtError::IdOutOfRange(256))
    );
}

#[test]
fn the_handshake_round_trips_its_listen_port() {
    let mut h = ExtensionHandshake::local(&[("ut_metadata", 3)], None);
    h.listen_port = Some(65535);
    let payload = h.encode();
    assert!(
        payload.windows(3).any(|w| w == b"1:p"),
        "the key is a single `p`, which is what every client sends: {:?}",
        String::from_utf8_lossy(&payload)
    );
    let back = ExtensionHandshake::parse(&payload).expect("parses");
    assert_eq!(back.listen_port, Some(65535));

    // 65536 does not fit in a u16 and is dropped rather than truncated to 0.
    let too_big = b"d1:p i65536ee";
    let h = ExtensionHandshake::parse(b"d1:pi65536ee").expect("the rest parses");
    assert_eq!(h.listen_port, None);
}

#[test]
fn a_piece_of_u32_max_minus_one_is_legal() {
    // `piece` is a u32 on the wire, so u32::MAX is the last legal value and u32::MAX + 1 is not.
    let top = format!("d8:msg_typei1e5:piecei{}e10:total_sizei1ee", u32::MAX - 1);
    let (msg, used) = MetadataMsg::parse(top.as_bytes()).expect("parses");
    assert_eq!(used, top.len());
    assert!(matches!(msg, MetadataMsg::Data { piece, .. } if piece == u32::MAX - 1));

    let atm = format!("d8:msg_typei0e5:piecei{}ee", u32::MAX);
    let (msg, _) = MetadataMsg::parse(atm.as_bytes()).expect("parses");
    assert!(matches!(msg, MetadataMsg::Request { piece } if piece == u32::MAX));

    let over = format!("d8:msg_typei0e5:piecei{}ee", u32::MAX as u64 + 1);
    assert!(matches!(
        MetadataMsg::parse(over.as_bytes()),
        Err(MetadataError::PieceOutOfRange(_))
    ));
}
