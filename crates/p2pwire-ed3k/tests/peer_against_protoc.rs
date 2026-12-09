//! §5.4's `Peer` and `FileInfo` against `protoc` (libprotoc 36.1).
//!
//! Oracles:
//!
//! ```text
//! Peer{id, ep4}           0a1000112233445566778899aabbccddeeff12067f0000011ae1
//! FileInfo{root(32B),size,name,sources,duration,bitrate,title,codec}
//!   0a20 000102...1e1f 10d285d8cc04 1a09 "movie.mkv" 280c 30982a 388019
//!   6a07 "A Title" 7204 "h264"
//! ```

use p2pwire_ed3k::peer::{
    FileInfo, Peer, COMPACT_NODE_V4, COMPACT_NODE_V6, MAX_CODEC, MAX_NAME, MAX_TAG,
};

const ID: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];
const EP4: [u8; 6] = [0x7f, 0x00, 0x00, 0x01, 0x1a, 0xe1];

#[test]
fn peer_matches_protoc() {
    let want = Peer {
        id: ID.to_vec(),
        ep4: Some(EP4.to_vec()),
        ..Peer::default()
    };
    assert_eq!(
        hex::encode(want.encode()),
        "0a1000112233445566778899aabbccddeeff12067f0000011ae1"
    );
    let body = hex::decode("0a1000112233445566778899aabbccddeeff12067f0000011ae1").unwrap();
    assert_eq!(Peer::decode(&body), Ok(want));
}

#[test]
fn fileinfo_matches_protoc() {
    let want = FileInfo {
        // §7: a root is 32 bytes. A shorter one is refused (see the test below).
        root: (0u8..32).collect(),
        size: 1_234_567_890,
        name: "movie.mkv".to_owned(),
        sources: 12,
        duration: 5400,
        bitrate: 3200,
        title: "A Title".to_owned(),
        codec: "h264".to_owned(),
        ..FileInfo::default()
    };
    let hex = "0a20000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f10d285d8cc041a096d6f7669652e6d6b76280c30982a3880196a0741205469746c65720468323634";
    assert_eq!(hex::encode(want.encode()), hex, "protoc's bytes");
    assert_eq!(FileInfo::decode(&hex::decode(hex).unwrap()), Ok(want));
}

#[test]
fn a_root_that_is_not_32_bytes_is_malformed() {
    // §5.4's layout and §7: a root is a 32-byte BLAKE3 value. The first version of this
    // test used four bytes and the decoder correctly refused it.
    let short = [0x0a, 0x04, 1, 2, 3, 4];
    assert_eq!(
        FileInfo::decode(&short),
        Err(p2pwire_ed3k::messages::HelloError::BadEndpoint { len: 4, want: 32 })
    );
    let mut sixteen = vec![0x22, 0x04, 1, 2, 3, 4];
    sixteen[0] = 0x22; // ed2k = 4
    assert_eq!(
        FileInfo::decode(&sixteen),
        Err(p2pwire_ed3k::messages::HelloError::BadEndpoint { len: 4, want: 16 })
    );
}

#[test]
fn a_compact_node_is_the_two_lengths_the_spec_gives() {
    // §5.4: "a compact node is node_id(16) ‖ endpoint: 22 bytes (IPv4) or 34 bytes (IPv6)."
    assert_eq!(COMPACT_NODE_V4, 22);
    assert_eq!(COMPACT_NODE_V6, 34);
    let p = Peer { id: ID.to_vec(), ep4: Some(EP4.to_vec()), ..Peer::default() };
    let c = p.compact(false).expect("has both halves");
    assert_eq!(c.len(), 22);
    assert_eq!(&c[..16], &ID);
    assert_eq!(&c[16..], &EP4);
}

#[test]
fn a_relay_list_must_be_whole_compact_nodes() {
    // 22 bytes of relays4 parses; 23 does not (§0's fixed-layout rule).
    let p = Peer { id: ID.to_vec(), ..Peer::default() };
    let mut whole = Peer { relays4: vec![0u8; 22], ..p.clone() };
    assert_eq!(Peer::decode(&whole.encode()), Ok(whole.clone()));

    whole.relays4 = vec![0u8; 23];
    let body = whole.encode();
    assert_eq!(
        Peer::decode(&body),
        Err(p2pwire_ed3k::messages::HelloError::BadEndpoint { len: 23, want: 22 })
    );
}

#[test]
fn the_name_and_tag_caps_are_the_specs_numbers() {
    // §10.7: name at most 255 B. §5.4: tags at most 128 B, codec at most 32 B.
    assert_eq!((MAX_NAME, MAX_TAG, MAX_CODEC), (255, 128, 32));

    let mut ok = FileInfo::default();
    ok.name = "n".repeat(255);
    assert!(FileInfo::decode(&ok.encode()).is_ok(), "255 is allowed");

    let mut over = FileInfo::default();
    over.name = "n".repeat(256);
    assert_eq!(
        FileInfo::decode(&over.encode()),
        Err(p2pwire_ed3k::messages::HelloError::TextTooLong(256))
    );

    let mut long_codec = FileInfo::default();
    long_codec.codec = "c".repeat(33);
    assert!(FileInfo::decode(&long_codec.encode()).is_err(), "codec caps at 32");
}
