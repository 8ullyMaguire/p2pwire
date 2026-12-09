//! `session`: the peer half of the wire — what a session sends, what it refuses, and what it
//! hands back when the bytes arrive in pieces.
//!
//! Every test here runs over an in-memory duplex, because the module's own claim is that it works
//! over anything that reads and writes bytes. A `TcpStream` would test the kernel, not this code.

use std::io::{self, Read, Write};

use p2pwire_bittorrent::metainfo::InfoHashes;
use p2pwire_bittorrent::session::{
    accepts_handshake, handshake_hash, have, request, Session, SessionError,
};
use p2pwire_bittorrent::wire::{Handshake, Message, Reserved};

/// A socket made of two vectors: what the peer sent us, and what we sent it.
struct Duplex {
    inbound: Vec<u8>,
    at: usize,
    outbound: Vec<u8>,
    /// The largest single `read`, to make chunking arbitrary.
    chunk: usize,
}

impl Duplex {
    fn with(inbound: Vec<u8>) -> Duplex {
        Duplex {
            inbound,
            at: 0,
            outbound: Vec::new(),
            chunk: usize::MAX,
        }
    }

    fn chunked(mut self, chunk: usize) -> Duplex {
        self.chunk = chunk;
        self
    }
}

impl Read for Duplex {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.inbound.len() - self.at;
        let n = left.min(buf.len()).min(self.chunk);
        buf[..n].copy_from_slice(&self.inbound[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

impl Write for Duplex {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.outbound.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

const V1: [u8; 20] = [0x11; 20];
// Distinct bytes on purpose: with a uniform hash, every twenty-byte slice is the same slice and
// the truncation rule cannot be observed.
const V2: [u8; 32] = {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = 0x20 + i as u8;
        i += 1;
    }
    out
};
const OTHER: [u8; 20] = [0x99; 20];
const PEER: [u8; 20] = *b"-PW0001-abcdefghijkl";
const OURS: [u8; 20] = *b"-PW0001-mnopqrstuvwx";

fn v1_only() -> InfoHashes {
    InfoHashes {
        v1: Some(V1),
        v2: None,
    }
}

fn hybrid() -> InfoHashes {
    InfoHashes {
        v1: Some(V1),
        v2: Some(V2),
    }
}

fn v2_only() -> InfoHashes {
    InfoHashes {
        v1: None,
        v2: Some(V2),
    }
}

fn truncated_v2() -> [u8; 20] {
    let mut out = [0u8; 20];
    out.copy_from_slice(&V2[..20]);
    out
}

fn handshake(reserved: Reserved, info_hash: [u8; 20]) -> Vec<u8> {
    Handshake::new(reserved, info_hash, PEER)
        .to_bytes()
        .to_vec()
}

fn our_handshake() -> Handshake {
    Handshake::new(Reserved::V2, V1, OURS)
}

#[test]
fn a_handshake_carries_the_v1_hash_and_falls_back_to_the_truncated_v2() {
    // BEP 52: a v2-only torrent puts the first 20 bytes of its 32-byte hash in the same field.
    assert_eq!(handshake_hash(&v1_only()), Some(V1));
    assert_eq!(handshake_hash(&v2_only()), Some(truncated_v2()));
    assert_eq!(
        handshake_hash(&hybrid()),
        Some(V1),
        "v1 wins when both exist"
    );
    assert_eq!(handshake_hash(&InfoHashes { v1: None, v2: None }), None);
}

#[test]
fn either_wire_name_is_accepted_from_a_peer_that_can_serve_it() {
    assert!(accepts_handshake(&v1_only(), &V1, false));
    assert!(accepts_handshake(&hybrid(), &V1, false));
    // The truncated v2 form, from a peer that set the bit.
    assert!(accepts_handshake(&hybrid(), &truncated_v2(), true));
    assert!(accepts_handshake(&v2_only(), &truncated_v2(), true));
}

#[test]
fn the_truncated_v2_form_is_refused_from_a_peer_without_the_bit() {
    // "a peer that does not set the bit and sends 20 bytes of a v2 hash is naming something it
    // cannot serve" — the rule the doc states, and the one a hybrid torrent needs too.
    assert!(!accepts_handshake(&hybrid(), &truncated_v2(), false));
    assert!(!accepts_handshake(&v2_only(), &truncated_v2(), false));
}

#[test]
fn another_torrent_is_never_accepted() {
    for info in [v1_only(), hybrid(), v2_only()] {
        for speaks in [false, true] {
            assert!(
                !accepts_handshake(&info, &OTHER, speaks),
                "{info:?} {speaks}"
            );
        }
    }
}

fn connect(duplex: Duplex, info: &InfoHashes) -> Result<Session<Duplex>, SessionError> {
    Session::connect(duplex, our_handshake(), info)
}

#[test]
fn connect_sends_our_handshake_before_it_reads() {
    let mut inbound = handshake(Reserved::NONE, V1);
    inbound.extend_from_slice(&[0, 0, 0, 1, 5]); // a bitfield, in the same segment
    let session = connect(Duplex::with(inbound), &v1_only()).expect("a matching peer");
    assert_eq!(
        session.into_inner().outbound,
        our_handshake().to_bytes().to_vec()
    );
}

#[test]
fn a_reply_naming_another_torrent_is_refused() {
    let err = match connect(Duplex::with(handshake(Reserved::NONE, OTHER)), &v1_only()) {
        Ok(_) => panic!("a different torrent must not connect"),
        Err(e) => e,
    };
    assert!(matches!(err, SessionError::WrongTorrent { got } if got == OTHER));
}

#[test]
fn a_v2_only_torrent_needs_a_peer_with_the_bit() {
    let err = match connect(
        Duplex::with(handshake(Reserved::NONE, truncated_v2())),
        &v2_only(),
    ) {
        Ok(_) => panic!("no bit, no hashes"),
        Err(e) => e,
    };
    assert!(matches!(err, SessionError::V2NotSupported { .. }));

    let session = connect(
        Duplex::with(handshake(Reserved::V2, truncated_v2())),
        &v2_only(),
    )
    .expect("the peer speaks v2");
    assert!(session.peer().reserved.supports_v2());
}

#[test]
fn a_peer_that_closes_before_sixty_eight_bytes_is_truncated() {
    let err = match connect(Duplex::with(vec![0u8; 30]), &v1_only()) {
        Ok(_) => panic!("30 bytes is not a handshake"),
        Err(e) => e,
    };
    assert!(matches!(err, SessionError::Truncated { buffered: 30 }));
}

#[test]
fn bytes_that_arrived_with_the_handshake_are_not_dropped() {
    // A peer may put its bitfield in the same segment; dropping it desynchronises the stream in a
    // way that looks like a peer bug.
    let mut inbound = handshake(Reserved::NONE, V1);
    inbound.extend_from_slice(&[0, 0, 0, 1, 5]);
    let mut session = connect(Duplex::with(inbound), &v1_only()).expect("a matching peer");
    assert_eq!(
        session.read_bytes(),
        68 + 5,
        "the segment was read whole, so the counter says so"
    );
    let message = session.next_message().expect("the bitfield, still there");
    assert_eq!(message, Message::new(5, vec![]));
}

#[test]
fn messages_are_returned_however_the_bytes_are_chunked() {
    // One segment per byte: the framing, the id and the payload all arrive apart.
    let mut inbound = handshake(Reserved::NONE, V1);
    let request_bytes = p2pwire_bittorrent::wire::encode_message(&request(7, 16384, 16384));
    inbound.extend_from_slice(&request_bytes);
    let duplex = Duplex::with(inbound).chunked(1);
    let mut session = connect(duplex, &v1_only()).expect("a matching peer");
    let message = session.next_message().expect("a whole message");
    assert_eq!(
        p2pwire_bittorrent::session::parse_request(&message),
        Some((7, 16384, 16384))
    );
}

#[test]
fn a_keepalive_is_information_and_is_returned() {
    // Hiding it would make an idle connection look dead.
    let mut inbound = handshake(Reserved::NONE, V1);
    inbound.extend_from_slice(&[0, 0, 0, 0]);
    let mut session = connect(Duplex::with(inbound), &v1_only()).expect("a matching peer");
    assert_eq!(
        session.next_message().expect("a keepalive"),
        Message::KeepAlive
    );
}

#[test]
fn closing_between_messages_is_clean_and_mid_message_is_not() {
    // Nothing buffered: the peer closed cleanly.
    let mut session =
        connect(Duplex::with(handshake(Reserved::NONE, V1)), &v1_only()).expect("a matching peer");
    assert!(matches!(session.next_message(), Err(SessionError::Closed)));

    // A length prefix with no payload: the stream is now meaningless.
    let mut inbound = handshake(Reserved::NONE, V1);
    inbound.extend_from_slice(&[0, 0, 0, 5, 6]);
    let mut session = connect(Duplex::with(inbound), &v1_only()).expect("a matching peer");
    assert!(matches!(
        session.next_message(),
        Err(SessionError::Truncated { buffered: 5 })
    ));
}

#[test]
fn the_byte_counters_include_the_handshake() {
    let mut inbound = handshake(Reserved::NONE, V1);
    let have_bytes = p2pwire_bittorrent::wire::encode_message(&have(3));
    inbound.extend_from_slice(&have_bytes);
    // Chunked at the handshake's length, so the `have` needs a read of its own: with the whole
    // segment delivered at once the counter would never be asked to grow after connect.
    let mut session =
        connect(Duplex::with(inbound).chunked(68), &v1_only()).expect("a matching peer");
    assert_eq!(session.written_bytes(), 68);
    assert_eq!(
        session.read_bytes(),
        68,
        "the handshake, and only the handshake, so far"
    );
    session.next_message().expect("the have");
    assert_eq!(
        session.read_bytes(),
        68 + have_bytes.len() as u64,
        "the read that fetched it counts"
    );
}

#[test]
fn a_sent_message_is_counted_and_flushed() {
    let mut session =
        connect(Duplex::with(handshake(Reserved::NONE, V1)), &v1_only()).expect("a matching peer");
    let bytes = p2pwire_bittorrent::wire::encode_message(&request(0, 0, 16384));
    session.send(&request(0, 0, 16384)).expect("sent");
    assert_eq!(session.written_bytes(), 68 + bytes.len() as u64);
    assert_eq!(session.into_inner().outbound.len(), 68 + bytes.len());
}

#[test]
fn two_messages_in_one_segment_are_both_returned() {
    // Serving the second must not re-serve the first: the consumed bytes are drained, not merely
    // skipped over.
    let mut inbound = handshake(Reserved::NONE, V1);
    inbound.extend_from_slice(&p2pwire_bittorrent::wire::encode_message(&have(1)));
    inbound.extend_from_slice(&p2pwire_bittorrent::wire::encode_message(&have(2)));
    let mut session = connect(Duplex::with(inbound), &v1_only()).expect("a matching peer");
    let first = session.next_message().expect("the first have");
    let second = session.next_message().expect("the second have");
    use p2pwire_bittorrent::session::parse_have;
    assert_eq!(parse_have(&first), Some(1));
    assert_eq!(parse_have(&second), Some(2));
}

#[test]
fn a_v2_only_torrent_still_refuses_another_torrents_name() {
    // Setting the bit is not a licence to name anything: it makes the truncated v2 form readable,
    // nothing more.
    let err = match connect(Duplex::with(handshake(Reserved::V2, OTHER)), &v2_only()) {
        Ok(_) => panic!("a different torrent must not connect"),
        Err(e) => e,
    };
    assert!(matches!(err, SessionError::WrongTorrent { got } if got == OTHER));
}

#[test]
fn the_typed_readers_are_strict_about_length() {
    use p2pwire_bittorrent::session::{parse_have, parse_request};
    use p2pwire_bittorrent::wire::Message;

    // A request is twelve bytes exactly: a decoder that accepts thirteen has to invent a meaning
    // for the extra byte, and two clients will invent differently.
    assert_eq!(
        parse_request(&Message::new(6, vec![0; 12])),
        Some((0, 0, 0))
    );
    assert_eq!(parse_request(&Message::new(6, vec![0; 13])), None);
    assert_eq!(parse_request(&Message::new(6, vec![0; 11])), None);

    assert_eq!(parse_have(&Message::new(4, vec![0, 0, 0, 7])), Some(7));
    assert_eq!(parse_have(&Message::new(4, vec![0, 0, 0, 7, 0])), None);
    assert_eq!(parse_have(&Message::new(4, vec![0, 0, 7])), None);

    // A piece may carry an empty block: eight bytes is a whole message, not a short one.
    let empty = Message::new(7, vec![0, 0, 0, 1, 0, 0, 0, 2]);
    assert_eq!(
        p2pwire_bittorrent::session::parse_piece(&empty),
        Some((1, 2, &[][..]))
    );
    assert_eq!(
        p2pwire_bittorrent::session::parse_piece(&Message::new(7, vec![0; 7])),
        None
    );
}
