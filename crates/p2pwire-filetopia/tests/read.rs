//! The whole read path: frame, decrypt, inflate — the pipeline `P2PPacketReader.nextPacket`
//! performs in one method.
//!
//! ```text
//! Header h = decodeHeader(buf, headerKey);      // 4 bytes
//! body = buf.get(h.len);                        // framing
//! plain = sKey.isEmpty() ? cipher.update(body) : FastCrypt.Decrypt(body, sKey, len);
//! return h.type == 186 ? plain : Zlib.decompress(plain);
//! ```
//!
//! Each layer is proved separately (`header.rs`, `frame.rs`, `body.rs`, `zlib.rs`); this file
//! proves they compose, and the end-to-end check is against the client's own writer.

use p2pwire_filetopia::frame::{frame, read, ReadError};
use p2pwire_filetopia::header::HeaderType;
use p2pwire_filetopia::zlib::deflate;

#[test]
fn a_reqsmall_packet_is_not_inflated_and_its_body_is_the_plaintext() {
    // Type 186 is the one channel the reader returns without decompressing.
    let body = b"raw bytes, not zlib";
    let wire = frame(HeaderType::ReqSmall, body, b"freqhead").expect("frame");
    let (msg, used) = read(&wire, b"freqhead").expect("read").expect("complete");
    assert_eq!(used, wire.len());
    assert_eq!(msg.kind, HeaderType::ReqSmall);
    assert_eq!(msg.body, body);
}

#[test]
fn any_other_type_is_inflated_after_decryption() {
    for kind in [
        HeaderType::Text,
        HeaderType::Request,
        HeaderType::Group,
        HeaderType::Buffer,
        HeaderType::BufComp,
    ] {
        let plain = b"a body that travels compressed";
        let comp = deflate(plain).expect("deflate");
        let wire = frame(kind, &comp, b"freqhead").expect("frame");
        let (msg, _) = read(&wire, b"freqhead").expect("read").expect("complete");
        assert_eq!(msg.kind, kind);
        assert_eq!(msg.body, plain, "{kind:?}");
    }
}

#[test]
fn a_short_buffer_is_not_consumed_at_any_layer() {
    let comp = deflate(b"hello").expect("deflate");
    let wire = frame(HeaderType::Text, &comp, b"freqhead").expect("frame");
    for have in 0..wire.len() {
        assert!(read(&wire[..have], b"freqhead").expect("short is not an error").is_none(), "{have}");
    }
    assert!(read(&wire, b"freqhead").expect("read").is_some());
}

#[test]
fn a_reqsmall_body_that_is_not_zlib_still_fails_when_the_type_says_inflate() {
    // The type decides, not the bytes: a Text packet whose body is not a zlib stream is a
    // corrupt packet, not an empty one.
    let wire = frame(HeaderType::Text, b"not zlib at all", b"freqhead").expect("frame");
    match read(&wire, b"freqhead") {
        Err(ReadError::Compressed(_)) => {}
        other => panic!("expected a decompression error, got {other:?}"),
    }
}

#[test]
fn the_body_cipher_is_applied_before_the_inflate_and_not_after() {
    // If the order were reversed the deflate stream would be encrypted and inflate would fail;
    // this test exists so a future refactor cannot silently swap them.
    let comp = deflate(b"order matters").expect("deflate");
    let wire = frame(HeaderType::Group, &comp, b"freqhead").expect("frame");
    // The bytes after the header must be ciphertext, not the deflate stream.
    assert_ne!(&wire[4..], &comp[..], "the body must be enciphered on the wire");
    let (msg, _) = read(&wire, b"freqhead").expect("read").expect("complete");
    assert_eq!(msg.body, b"order matters");
}
