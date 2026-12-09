//! The socket half: a peer session over anything that reads and writes bytes.
//!
//! `wire` can build a handshake and split a stream into messages, but that is a codec, and a
//! codec never written to a socket is a format description. This module is the peer: it sends
//! its handshake, refuses a reply that names a different torrent, and hands back messages as
//! they arrive — however the bytes were chunked on the way in.
//!
//! **Synchronous, and generic over `Read + Write`, on purpose.** Every crate in this workspace
//! is dependency-free and synchronous, so the same session runs over a `TcpStream`, over a test
//! duplex, or inside a runtime the consumer already has (ArchiveNet calls it from
//! `spawn_blocking`). A tokio dependency here would make a wire description into a client and
//! tie it to one runtime for no gain: the bytes are the same either way.
//!
//! What this layer does *not* do, deliberately: it does not pick peers, keep a piece queue,
//! remember what it already has, or decide when to choke someone. Those are policy and belong to
//! the swarm engine above it. A session here is one socket and one conversation, which is the
//! unit that can be tested against a real client.

use std::io::{self, Read, Write};

use crate::metainfo::InfoHashes;
use crate::wire::{
    encode_message, parse_message, FrameError, Handshake, HandshakeError, Message, HANDSHAKE_LEN,
};

/// The message type ids of BEP 3, plus BEP 10's extended message.
///
/// Named rather than inlined because a wrong id is silent: message 6 and message 7 are both
/// plausible-looking byte strings, and only one of them is a request.
pub mod id {
    /// No payload. We will not send you anything.
    pub const CHOKE: u8 = 0;
    /// No payload. You may request.
    pub const UNCHOKE: u8 = 1;
    /// No payload.
    pub const INTERESTED: u8 = 2;
    /// No payload.
    pub const NOT_INTERESTED: u8 = 3;
    /// Four bytes: a piece index we now hold.
    pub const HAVE: u8 = 4;
    /// One bit per piece, most significant bit of the first byte first.
    pub const BITFIELD: u8 = 5;
    /// Twelve bytes: index, begin, length.
    pub const REQUEST: u8 = 6;
    /// Nine or more bytes: index, begin, then the block.
    pub const PIECE: u8 = 7;
    /// Twelve bytes, same shape as a request.
    pub const CANCEL: u8 = 8;
    /// Two bytes: a DHT port.
    pub const PORT: u8 = 9;
    /// BEP 10: extension id, then the payload.
    pub const EXTENDED: u8 = 20;
}

/// What went wrong with a session.
#[derive(Debug)]
pub enum SessionError {
    /// The socket failed.
    Io(io::Error),
    /// The peer's reply was not a BitTorrent handshake.
    Handshake(HandshakeError),
    /// The peer sent a message whose length this crate refuses to allocate.
    Frame(FrameError),
    /// The peer answered a handshake for a different torrent.
    ///
    /// The session is not returned, so the socket is dropped and nothing is stored. This is the
    /// cheapest possible lie to catch: one comparison, before anything has been written to disk.
    WrongTorrent { got: [u8; 20] },
    /// A torrent with no v1 hash was offered to a peer that did not set BEP 52's v2 bit, so
    /// there is no agreed way to request the piece hashes.
    V2NotSupported { peer: [u8; 20] },
    /// The peer closed cleanly between messages.
    Closed,
    /// The peer closed in the middle of a message, so the stream is now meaningless.
    Truncated { buffered: usize },
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fn hex(b: &[u8]) -> String {
            b.iter().map(|x| format!("{x:02x}")).collect()
        }
        match self {
            SessionError::Io(e) => write!(f, "{e}"),
            SessionError::Handshake(e) => write!(f, "{e}"),
            SessionError::Frame(e) => write!(f, "{e}"),
            SessionError::WrongTorrent { got } => {
                write!(f, "peer answered for torrent {}, not ours", hex(got))
            }
            SessionError::V2NotSupported { peer } => write!(
                f,
                "peer {} did not set the v2 bit, and this torrent has no v1 hash to fall back on",
                hex(peer)
            ),
            SessionError::Closed => write!(f, "peer closed the connection"),
            SessionError::Truncated { buffered } => {
                write!(f, "peer closed mid-message with {buffered} bytes buffered")
            }
        }
    }
}

impl std::error::Error for SessionError {}

impl From<io::Error> for SessionError {
    fn from(e: io::Error) -> SessionError {
        SessionError::Io(e)
    }
}

impl From<HandshakeError> for SessionError {
    fn from(e: HandshakeError) -> SessionError {
        SessionError::Handshake(e)
    }
}

impl From<FrameError> for SessionError {
    fn from(e: FrameError) -> SessionError {
        SessionError::Frame(e)
    }
}

/// The 20 bytes a handshake carries for this torrent.
///
/// A v1 hash is used as-is. A v2-only torrent puts the **first 20 bytes of its 32-byte hash**
/// in the same field (BEP 52), which is why a v2 handshake can be matched against the v2 hash
/// and why the truncation is not a lossy shortcut invented here.
pub fn handshake_hash(info: &InfoHashes) -> Option<[u8; 20]> {
    match (info.v1, info.v2) {
        (Some(v1), _) => Some(v1),
        (None, Some(v2)) => {
            let mut out = [0u8; 20];
            out.copy_from_slice(&v2[..20]);
            Some(out)
        }
        (None, None) => None,
    }
}

/// Whether `got` names this torrent, under either of its wire names.
///
/// A hybrid torrent is two torrents in one file: the v1 hash identifies one view of it and the
/// truncated v2 hash the other, and a peer may legitimately use either. The truncated form is
/// only accepted when the peer speaks v2 - a peer that does not set the bit and sends 20 bytes
/// of a v2 hash is naming something it cannot serve.
pub fn accepts_handshake(info: &InfoHashes, got: &[u8; 20], peer_speaks_v2: bool) -> bool {
    if info.v1.as_ref() == Some(got) {
        return true;
    }
    // The truncated v2 form names the v2 view of the torrent, and that view is only obtainable
    // through BEP 52 messages. A peer that sent it without setting the bit is naming something it
    // has no agreed way to serve, so the form is accepted only from a peer that set it.
    peer_speaks_v2 && info.v2.as_ref().is_some_and(|v2| got[..] == v2[..20])
}

/// One open conversation with one peer.
pub struct Session<S> {
    io: S,
    peer: Handshake,
    ours: Handshake,
    /// Bytes read past the handshake but not yet consumed as a message.
    buf: Vec<u8>,
    read_total: u64,
    written_total: u64,
}

impl<S: Read + Write> Session<S> {
    /// Send our handshake, read theirs, and refuse it if it names another torrent.
    pub fn connect(
        mut io: S,
        ours: Handshake,
        info: &InfoHashes,
    ) -> Result<Session<S>, SessionError> {
        let expected = handshake_hash(info);

        io.write_all(&ours.to_bytes())?;
        io.flush()?;

        // Read at least a handshake, and keep whatever came with it: a peer is allowed to send
        // its bitfield in the same segment, and dropping those bytes would desynchronise the
        // stream in a way that looks like a peer bug.
        let mut buf = Vec::with_capacity(HANDSHAKE_LEN * 2);
        while buf.len() < HANDSHAKE_LEN {
            let mut chunk = [0u8; 4096];
            let n = io.read(&mut chunk)?;
            if n == 0 {
                return Err(SessionError::Truncated {
                    buffered: buf.len(),
                });
            }
            buf.extend_from_slice(&chunk[..n]);
        }

        let peer = Handshake::parse(&buf)?;

        // A torrent has up to two names on the wire: its v1 hash, and - for a hybrid or v2
        // torrent, when the peer sets the BEP 52 bit - the first 20 bytes of its v2 hash.
        // libtorrent uses the second on a hybrid torrent, so accepting only `handshake_hash`
        // would refuse the peers this torrent is meant to reach. Anything that is neither is
        // still refused, before a byte of it is stored.
        // With no v1 hash, the piece hashes are only obtainable through BEP 52 messages, so a
        // peer that did not set the bit cannot serve this torrent at all. Asked before the name,
        // because a v2-only torrent has one wire name and "you cannot serve this" is the useful
        // diagnosis; calling it the wrong torrent would be true but unhelpful. Refusing here also
        // beats failing later with "the root does not match" and blaming the bytes.
        if info.v1.is_none() && !peer.reserved.supports_v2() {
            return Err(SessionError::V2NotSupported { peer: peer.peer_id });
        }

        if expected.is_some()
            && !accepts_handshake(info, &peer.info_hash, peer.reserved.supports_v2())
        {
            return Err(SessionError::WrongTorrent {
                got: peer.info_hash,
            });
        }

        // Every byte the socket gave us was read, including any that came after the handshake: a
        // counter starting at 68 would lose the peer's bitfield from its own total.
        let read_total = buf.len() as u64;
        buf.drain(..HANDSHAKE_LEN);
        Ok(Session {
            io,
            peer,
            ours,
            buf,
            read_total,
            written_total: HANDSHAKE_LEN as u64,
        })
    }

    /// The peer's handshake, as received.
    pub fn peer(&self) -> &Handshake {
        &self.peer
    }

    /// Our own handshake, as sent.
    pub fn ours(&self) -> &Handshake {
        &self.ours
    }

    /// Bytes read from the socket, including the handshake.
    pub fn read_bytes(&self) -> u64 {
        self.read_total
    }

    /// Bytes written to the socket, including the handshake.
    pub fn written_bytes(&self) -> u64 {
        self.written_total
    }

    /// Send one message and flush it.
    ///
    /// Flushed every time on purpose: a request that sits in a buffer is indistinguishable from
    /// a peer that is not answering, and the layer above is the one that decides how long to
    /// wait. Callers that batch should say so at the call site rather than here.
    pub fn send(&mut self, message: &Message) -> Result<(), SessionError> {
        let bytes = encode_message(message);
        self.io.write_all(&bytes)?;
        self.io.flush()?;
        self.written_total += bytes.len() as u64;
        Ok(())
    }

    /// Read the next whole message, blocking until it arrives.
    ///
    /// Messages are returned exactly as framed — keep-alives included, because a keep-alive is
    /// information (the peer is alive and not choking us) and hiding it would make an idle
    /// connection look dead.
    ///
    /// Timeouts are the socket's business: set one on the underlying stream if the caller needs
    /// a bound. There is no timer in here, because a session with a clock is a scheduler.
    pub fn next_message(&mut self) -> Result<Message, SessionError> {
        loop {
            if let Some((message, used)) = parse_message(&self.buf)? {
                self.buf.drain(..used);
                return Ok(message);
            }

            let mut chunk = [0u8; 16 * 1024];
            let n = self.io.read(&mut chunk)?;
            if n == 0 {
                return if self.buf.is_empty() {
                    Err(SessionError::Closed)
                } else {
                    Err(SessionError::Truncated {
                        buffered: self.buf.len(),
                    })
                };
            }
            self.read_total += n as u64;
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    /// Split the stream back into its two halves.
    pub fn into_inner(self) -> S {
        self.io
    }
}

// ---------------------------------------------------------------------------------------------
// Typed messages
// ---------------------------------------------------------------------------------------------

/// A `request`: piece index, block offset, block length — twelve bytes, exactly.
pub fn request(index: u32, begin: u32, length: u32) -> Message {
    let mut payload = Vec::with_capacity(12);
    payload.extend_from_slice(&index.to_be_bytes());
    payload.extend_from_slice(&begin.to_be_bytes());
    payload.extend_from_slice(&length.to_be_bytes());
    Message::new(id::REQUEST, payload)
}

/// Read a `request`. `None` if the payload is not exactly twelve bytes.
///
/// Strict on length: a decoder that accepts a thirteen-byte request has to decide what the
/// extra byte means, and two clients will decide differently.
pub fn parse_request(message: &Message) -> Option<(u32, u32, u32)> {
    let Message::Typed { payload, .. } = message else {
        return None;
    };
    if payload.len() != 12 {
        return None;
    }
    Some((
        u32::from_be_bytes(payload[0..4].try_into().ok()?),
        u32::from_be_bytes(payload[4..8].try_into().ok()?),
        u32::from_be_bytes(payload[8..12].try_into().ok()?),
    ))
}

/// A `piece`: index, offset, then the block.
pub fn piece(index: u32, begin: u32, block: &[u8]) -> Message {
    let mut payload = Vec::with_capacity(8 + block.len());
    payload.extend_from_slice(&index.to_be_bytes());
    payload.extend_from_slice(&begin.to_be_bytes());
    payload.extend_from_slice(block);
    Message::new(id::PIECE, payload)
}

/// Read a `piece` as index, offset and the block itself.
pub fn parse_piece(message: &Message) -> Option<(u32, u32, &[u8])> {
    let Message::Typed { payload, .. } = message else {
        return None;
    };
    if payload.len() < 8 {
        return None;
    }
    Some((
        u32::from_be_bytes(payload[0..4].try_into().ok()?),
        u32::from_be_bytes(payload[4..8].try_into().ok()?),
        &payload[8..],
    ))
}

/// A `have`: one four-byte piece index.
pub fn have(index: u32) -> Message {
    Message::new(id::HAVE, index.to_be_bytes().to_vec())
}

/// Read a `have`. `None` unless the payload is exactly four bytes.
pub fn parse_have(message: &Message) -> Option<u32> {
    let Message::Typed { payload, .. } = message else {
        return None;
    };
    if payload.len() != 4 {
        return None;
    }
    Some(u32::from_be_bytes(payload[0..4].try_into().ok()?))
}

/// A `piece`'s index, used by cancel as well: the two messages share a twelve-byte shape.
pub fn cancel(index: u32, begin: u32, length: u32) -> Message {
    let mut payload = Vec::with_capacity(12);
    payload.extend_from_slice(&index.to_be_bytes());
    payload.extend_from_slice(&begin.to_be_bytes());
    payload.extend_from_slice(&length.to_be_bytes());
    Message::new(id::CANCEL, payload)
}

/// No payload.
pub fn choke() -> Message {
    Message::new(id::CHOKE, Vec::new())
}

/// No payload.
pub fn unchoke() -> Message {
    Message::new(id::UNCHOKE, Vec::new())
}

/// No payload.
pub fn interested() -> Message {
    Message::new(id::INTERESTED, Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{Reserved, MAX_MESSAGE};

    /// An in-memory socket that returns exactly what it was given, in pieces no larger than
    /// `chunk`.
    ///
    /// It exists so a test can make a message arrive one byte at a time. A real socket will not
    /// reproduce a split header on demand, and a split header is where stream reassembly breaks.
    struct Duplex {
        inbound: Vec<u8>,
        outbound: Vec<u8>,
        chunk: usize,
        reads: usize,
    }

    impl Duplex {
        fn new(inbound: Vec<u8>, chunk: usize) -> Duplex {
            Duplex {
                inbound,
                outbound: Vec::new(),
                chunk,
                reads: 0,
            }
        }

        /// Drained of the handshake, for tests that care only about the message traffic.
        fn sent(&self) -> Vec<u8> {
            self.outbound[HANDSHAKE_LEN..].to_vec()
        }
    }

    impl Read for Duplex {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.reads += 1;
            let n = self.inbound.len().min(buf.len()).min(self.chunk.max(1));
            buf[..n].copy_from_slice(&self.inbound[..n]);
            self.inbound.drain(..n);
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

    fn v1() -> InfoHashes {
        InfoHashes {
            v1: Some([7u8; 20]),
            v2: None,
        }
    }

    fn v2_only() -> InfoHashes {
        InfoHashes {
            v1: None,
            v2: Some([9u8; 32]),
        }
    }

    fn our_handshake(info: &InfoHashes) -> Handshake {
        Handshake::new(
            Reserved::EXTENSION.union(Reserved::V2),
            handshake_hash(info).unwrap(),
            *b"-AN0001-archivenet01",
        )
    }

    fn peer_handshake(info: &InfoHashes, reserved: Reserved) -> Vec<u8> {
        Handshake::new(
            reserved,
            handshake_hash(info).unwrap(),
            *b"-qB5300-000000000001",
        )
        .to_bytes()
        .to_vec()
    }

    #[test]
    fn connect_sends_our_handshake_and_keeps_theirs() {
        let info = v1();
        let ours = our_handshake(&info);
        let wire = Duplex::new(peer_handshake(&info, Reserved::EXTENSION), 4096);

        let session =
            Session::connect(wire, ours, &info).expect("a matching handshake is accepted");

        assert_eq!(session.peer().info_hash, handshake_hash(&info).unwrap());
        assert_eq!(session.peer().peer_id, *b"-qB5300-000000000001");
        assert!(session.peer().reserved.supports_extensions());
        // Our handshake went out in full, before anything else.
        assert_eq!(
            &session.into_inner().outbound[..HANDSHAKE_LEN],
            &ours.to_bytes()[..]
        );
    }

    #[test]
    fn connect_accepts_the_truncated_v2_hash_of_a_hybrid_torrent() {
        // Found against qBittorrent v5.3.1: for a hybrid torrent, libtorrent answers with the
        // first 20 bytes of the v2 hash, not with the v1 hash. Both name the same torrent, and a
        // client that only accepts the v1 spelling refuses every real v2-capable peer.
        let v2 = [0x5cu8; 32];
        let info = InfoHashes {
            v1: Some([9u8; 20]),
            v2: Some(v2),
        };
        let mut truncated = [0u8; 20];
        truncated.copy_from_slice(&v2[..20]);
        let peer = Handshake {
            reserved: Reserved::V2,
            info_hash: truncated,
            peer_id: *b"-qB5300-000000000001",
        };
        let wire = Duplex::new(peer.to_bytes().to_vec(), 4096);

        let session = Session::connect(wire, our_handshake(&info), &info)
            .expect("the same torrent under its other name");
        assert_eq!(session.peer().info_hash, truncated);
    }

    #[test]
    fn connect_refuses_a_handshake_for_another_torrent() {
        let info = v1();
        let other = InfoHashes {
            v1: Some([8u8; 20]),
            v2: None,
        };
        let wire = Duplex::new(peer_handshake(&other, Reserved::EXTENSION), 4096);

        match Session::connect(wire, our_handshake(&info), &info) {
            Err(SessionError::WrongTorrent { got }) => assert_eq!(got, [8u8; 20]),
            Err(e) => panic!("expected WrongTorrent, got {e:?}"),
            Ok(_) => panic!("a handshake for another torrent was accepted"),
        }
    }

    #[test]
    fn connect_refuses_a_peer_that_does_not_speak_bittorrent() {
        let info = v1();
        let mut junk = vec![0x42u8; HANDSHAKE_LEN];
        junk[0] = 19; // a plausible length, so the refusal is about the string, not the length
        let wire = Duplex::new(junk, 4096);

        match Session::connect(wire, our_handshake(&info), &info) {
            Err(SessionError::Handshake(HandshakeError::WrongProtocol)) => {}
            other => panic!("expected WrongProtocol, got {:?}", other.err()),
        }
    }

    #[test]
    fn connect_refuses_a_v2_only_torrent_on_a_peer_without_the_v2_bit() {
        let info = v2_only();
        // The hash matches, so the only thing wrong is the missing capability bit.
        let wire = Duplex::new(peer_handshake(&info, Reserved::EXTENSION), 4096);

        match Session::connect(wire, our_handshake(&info), &info) {
            Err(SessionError::V2NotSupported { .. }) => {}
            Err(e) => panic!("expected V2NotSupported, got {e:?}"),
            Ok(_) => panic!("a peer that cannot exchange piece hashes was accepted"),
        }
    }

    #[test]
    fn a_v2_only_handshake_carries_the_truncated_hash() {
        let info = v2_only();
        assert_eq!(handshake_hash(&info).unwrap(), [9u8; 20]);
    }

    #[test]
    fn a_message_split_across_reads_is_reassembled() {
        let info = v1();
        let mut inbound = peer_handshake(&info, Reserved::V2);
        inbound.extend_from_slice(&encode_message(&have(7)));

        // One byte per read: every field crosses a read boundary.
        let mut session = Session::connect(Duplex::new(inbound, 1), our_handshake(&info), &info)
            .expect("handshake");

        assert_eq!(session.next_message().expect("a message"), have(7));
    }

    #[test]
    fn two_messages_in_one_read_are_returned_one_at_a_time() {
        let info = v1();
        let mut inbound = peer_handshake(&info, Reserved::V2);
        inbound.extend_from_slice(&encode_message(&unchoke()));
        inbound.extend_from_slice(&encode_message(&have(3)));

        let mut session = Session::connect(Duplex::new(inbound, 4096), our_handshake(&info), &info)
            .expect("handshake");

        assert_eq!(session.next_message().expect("first"), unchoke());
        assert_eq!(session.next_message().expect("second"), have(3));
    }

    #[test]
    fn a_keepalive_is_a_message_not_a_silence() {
        let info = v1();
        let mut inbound = peer_handshake(&info, Reserved::V2);
        inbound.extend_from_slice(&[0, 0, 0, 0]);

        let mut session = Session::connect(Duplex::new(inbound, 4096), our_handshake(&info), &info)
            .expect("handshake");

        assert_eq!(
            session.next_message().expect("a keepalive"),
            Message::KeepAlive
        );
    }

    #[test]
    fn an_oversized_length_is_refused_on_the_session_path() {
        let info = v1();
        let mut inbound = peer_handshake(&info, Reserved::V2);
        inbound.extend_from_slice(&((MAX_MESSAGE + 1) as u32).to_be_bytes());

        let mut session = Session::connect(Duplex::new(inbound, 4096), our_handshake(&info), &info)
            .expect("handshake");

        match session.next_message() {
            Err(SessionError::Frame(FrameError::LengthTooLarge(n))) => {
                assert_eq!(n, MAX_MESSAGE + 1)
            }
            other => panic!("expected LengthTooLarge, got {other:?}"),
        }
    }

    #[test]
    fn a_clean_close_between_messages_is_closed_not_truncated() {
        let info = v1();
        let mut session = Session::connect(
            Duplex::new(peer_handshake(&info, Reserved::V2), 4096),
            our_handshake(&info),
            &info,
        )
        .expect("handshake");

        match session.next_message() {
            Err(SessionError::Closed) => {}
            other => panic!("expected Closed, got {other:?}"),
        }
    }

    #[test]
    fn a_close_mid_message_is_truncated_and_says_how_many_bytes() {
        let info = v1();
        let mut inbound = peer_handshake(&info, Reserved::V2);
        inbound.extend_from_slice(&[0, 0, 0, 12, 7]); // a header promising nine more bytes

        let mut session = Session::connect(Duplex::new(inbound, 4096), our_handshake(&info), &info)
            .expect("handshake");

        match session.next_message() {
            Err(SessionError::Truncated { buffered }) => assert_eq!(buffered, 5),
            other => panic!("expected Truncated, got {other:?}"),
        }
    }

    #[test]
    fn a_request_is_twelve_bytes_and_a_thirteen_byte_one_is_refused() {
        let ok = request(3, 16_384, 16_384);
        assert_eq!(parse_request(&ok), Some((3, 16_384, 16_384)));

        let mut long = match &ok {
            Message::Typed { payload, .. } => payload.clone(),
            _ => unreachable!(),
        };
        long.push(0xff);
        assert_eq!(parse_request(&Message::new(id::REQUEST, long)), None);

        // And a piece is not a request, even though both are small typed messages.
        assert_eq!(parse_request(&piece(0, 0, b"x")), None);
        assert_eq!(parse_request(&Message::KeepAlive), None);
    }

    #[test]
    fn a_piece_carries_its_block_back_unchanged() {
        let block: Vec<u8> = (0..16_384).map(|i| (i % 251) as u8).collect();
        let message = piece(2, 32_768, &block);
        let (index, begin, got) = parse_piece(&message).expect("a piece");
        assert_eq!((index, begin), (2, 32_768));
        assert_eq!(got, &block[..]);
    }

    #[test]
    fn a_have_is_four_bytes() {
        assert_eq!(parse_have(&have(65_535)), Some(65_535));
        assert_eq!(parse_have(&Message::new(id::HAVE, vec![0, 0])), None);
    }

    #[test]
    fn sending_writes_the_framed_bytes_and_counts_them() {
        let info = v1();
        let mut session = Session::connect(
            Duplex::new(peer_handshake(&info, Reserved::V2), 4096),
            our_handshake(&info),
            &info,
        )
        .expect("handshake");

        session.send(&interested()).expect("send");
        let wire = session.into_inner();
        assert_eq!(wire.sent(), encode_message(&interested()));
    }
}
