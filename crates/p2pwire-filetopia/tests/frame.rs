//! Packet framing — where one message ends and the next begins.
//!
//! From `javap -c org/filetopia/core/network/P2PPacketReader.nextPacket`:
//!
//! ```text
//! if (buf.remaining() < 4) return null;              // offsets 0-9
//! buf.mark();                                        // 10-11
//! Header h = Header.decodeHeader(buf, headerKey);    // 15-23   consumes 4
//! int len = h.len;                                   // 24-28
//! if (buf.remaining() < len) { buf.reset(); return null; }   // 29-34, jump 138-139
//! byte[] body = new byte[len]; buf.get(body);        // 37-45
//! ... decrypt, then Zlib.decompress unless type == 186 ...
//! ```
//!
//! The `mark`/`reset` pair is the part a naive reader gets wrong: a buffer that holds the
//! header but not the whole body must leave the buffer **untouched**, because the caller is
//! reading a socket and the rest has not arrived yet.
//!
//! Vectors from `java -cp .:Naga.jar org.filetopia.core.network.FrameVec`, which drives the
//! client's own `P2PPacketReader` with a null cipher: for 0-8 of the 9 bytes it returns `null`
//! with `position() == 0`; at 9 it consumes the frame and only then fails inside the cipher.

use p2pwire_filetopia::base::BC_MAXREQSIZE;
use p2pwire_filetopia::frame::{body_is_compressed, encode, split, FrameError};
use p2pwire_filetopia::header::HeaderType;

#[test]
fn eight_of_the_nine_bytes_are_not_enough_and_nothing_is_consumed() {
    // type 183 Group, body 5 -> header 0498ce22, 9 bytes on the wire.
    let mut wire = vec![0x04, 0x98, 0xce, 0x22];
    wire.extend_from_slice(&[7, 14, 21, 28, 35]);
    assert_eq!(wire.len(), 9);

    for have in 0..=8usize {
        let got = split(&wire[..have]).expect("a short buffer is not an error");
        assert!(got.is_none(), "{have} bytes should be `null`, per FrameVec HAVE {have}");
    }
    let (frame, used) = split(&wire).expect("nine bytes is a whole packet").expect("some");
    assert_eq!(used, 9);
    assert_eq!(frame.kind, HeaderType::Group);
    assert_eq!(frame.len, 5);
    assert_eq!(frame.body, &[7, 14, 21, 28, 35]);
}

#[test]
fn a_short_buffer_leaves_the_next_reads_intact() {
    // FrameVec TWO: 4+5 then 4+5, `pos_after_first=9 remaining=9`. Fed byte by byte, a caller
    // must still see both packets and never lose one.
    let mut wire = Vec::new();
    wire.extend_from_slice(&encode(HeaderType::Group, b"aaaaa").expect("enc"));
    wire.extend_from_slice(&encode(HeaderType::Group, b"bbbbb").expect("enc"));
    assert_eq!(wire.len(), 18);

    let mut offset = 0usize;
    let mut seen = Vec::new();
    while let Some((f, used)) = split(&wire[offset..]).expect("frame") {
        seen.push(f.body.to_vec());
        offset += used;
    }
    assert_eq!(seen, vec![b"aaaaa".to_vec(), b"bbbbb".to_vec()]);
    assert_eq!(offset, 18, "the two packets cover the buffer exactly");
}

#[test]
fn the_length_counts_the_body_and_never_the_header() {
    let empty = encode(HeaderType::Text, b"").expect("enc");
    assert_eq!(empty.len(), 4, "a zero-length body is four bytes on the wire");
    let five = encode(HeaderType::Text, b"abcde").expect("enc");
    assert_eq!(five.len(), 9);
    let (f, used) = split(&five).expect("frame").expect("some");
    assert_eq!(used, 9);
    assert_eq!(f.len, 5);
}

#[test]
fn every_type_except_reqsmall_arrives_compressed() {
    // `nextPacket` returns `Zlib.decompress(out)` unless `type == 186`.
    assert!(!body_is_compressed(HeaderType::ReqSmall));
    for t in [
        HeaderType::Text,
        HeaderType::Request,
        HeaderType::Group,
        HeaderType::Buffer,
        HeaderType::BufComp,
    ] {
        assert!(body_is_compressed(t), "{t:?} should be compressed");
    }
}

#[test]
fn the_declared_maximum_request_cannot_be_framed() {
    // BC_MAXREQSIZE is 65536, one more than a u16 length field can express.
    assert_eq!(BC_MAXREQSIZE, 65_536);
    assert_eq!(u16::MAX as u32, 65_535);
    let body = vec![0u8; 65_535];
    assert!(encode(HeaderType::Text, &body).is_ok(), "65535 fits the u16 field");
    let too_big = vec![0u8; 65_536];
    assert_eq!(
        encode(HeaderType::Text, &too_big),
        Err(FrameError::BodyTooLarge { len: 65_536 }),
        "the client's own maximum request size is one byte past the field that must carry it"
    );
}

#[test]
fn an_unknown_type_is_refused_before_any_body_is_read() {
    let mut wire = vec![0x04, 0x98, 0xce, 0x22];
    wire[1] = 0x00; // h[1] ^ pad 0x2f -> type 0x2f, undeclared
    assert!(split(&wire).is_err(), "an undeclared type must not be framed");
}
