//! One packet off the front of a buffer: how many bytes it took, and what `Ok(None)` costs.
//!
//! `read` returns `Ok(None)` and consumes **nothing** — neither bytes nor keystream — so the
//! caller can try again when more bytes arrive. That is a claim about an RC4 stream, and it is
//! only testable by reading a second message after a partial one: if the partial read had
//! advanced the stream, the second message would come back as noise.

use p2pwire_filetopia::header::HeaderType;
use p2pwire_filetopia::session::Session;

fn session() -> Session {
    Session::new(b"a filetopia session key").expect("key")
}

#[test]
fn read_reports_the_packet_not_the_buffer() {
    let mut s = session();
    let first = s.write(HeaderType::Text, b"hello").expect("write");
    let second = s.write(HeaderType::Text, b"world").expect("write");

    let mut buf = first.clone();
    buf.extend_from_slice(&second);

    let (msg, used) = s.read(&buf).expect("split").expect("a whole packet");
    assert_eq!(msg.body, b"hello");
    assert_eq!(used, first.len(), "the first packet, not the whole buffer");
    assert!(used < buf.len());

    // And the second one is still there.
    let (msg, used2) = s.read(&buf[used..]).expect("split").expect("a packet");
    assert_eq!(msg.body, b"world");
    assert_eq!(used2, second.len());
}

#[test]
fn a_partial_packet_costs_no_keystream() {
    let mut s = session();
    let first = s.write(HeaderType::ReqSmall, b"abcdefgh").expect("write");

    // Feed all but the last byte: not a whole packet, so nothing may be consumed.
    assert_eq!(s.read(&first[..first.len() - 1]).expect("split"), None);

    // Now the whole thing. If the failed read had advanced the RC4 stream this would be noise.
    let (msg, used) = s.read(&first).expect("split").expect("a packet");
    assert_eq!(msg.body, b"abcdefgh", "the stream did not move");
    assert_eq!(used, first.len());
}

#[test]
fn only_reqsmall_travels_uncompressed() {
    let mut s = session();
    // A highly compressible body: compression is visible in the wire length.
    let body = vec![b'a'; 512];

    let small = s.write(HeaderType::ReqSmall, &body).expect("write");
    let comp = s.write(HeaderType::Text, &body).expect("write");
    assert!(
        comp.len() < small.len(),
        "a Text body is deflated: {} vs {}",
        comp.len(),
        small.len()
    );

    for kind in [HeaderType::ReqSmall, HeaderType::Text] {
        let mut s = session();
        let wire = s.write(kind, &body).expect("write");
        let (msg, _) = s.read(&wire).expect("split").expect("a packet");
        assert_eq!(msg.kind, kind);
        assert_eq!(msg.body, body, "the round trip is lossless for {kind:?}");
    }
}
