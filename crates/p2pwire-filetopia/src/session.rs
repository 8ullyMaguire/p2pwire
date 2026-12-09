//! A connection: one RC4 stream per direction, carried across packets.
//!
//! `P2PPacketReader`/`P2PPacketWriter` are given a `javax.crypto.Cipher` once and then call
//! `update` per packet, so the keystream continues across the whole connection. A session holds
//! that state; there is no API here that takes a key and a packet, because that API would be
//! wrong for every packet but the first.
//!
//! Per packet the order is the client's: on the way out, deflate when the type says compressed
//! and then encipher; on the way in, decipher and then inflate.

use crate::fastcrypt::FastCryptError;
use crate::keys::{stream_keys, KeyError};
use crate::frame::{encode, split, FrameError, Message};
use crate::header::HeaderType;
use crate::rc4::{Rc4, Rc4Error};
use crate::zlib::{deflate, inflate, ZlibError};

/// Why a packet could not be written or read.
#[derive(Debug)]
pub enum SessionError {
    /// The key was refused.
    Key(Rc4Error),
    /// An address could not key the connection.
    Address(KeyError),
    /// The framing layer refused the packet.
    Frame(FrameError),
    /// The legacy body cipher refused it.
    Cipher(FastCryptError),
    /// The body was not valid zlib, or could not be deflated.
    Compressed(ZlibError),
}

impl core::fmt::Display for SessionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SessionError::Key(e) => write!(f, "{e}"),
            SessionError::Address(e) => write!(f, "{e}"),
            SessionError::Frame(e) => write!(f, "{e}"),
            SessionError::Cipher(e) => write!(f, "{e}"),
            SessionError::Compressed(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for SessionError {}

impl From<Rc4Error> for SessionError {
    fn from(e: Rc4Error) -> Self {
        SessionError::Key(e)
    }
}

impl From<KeyError> for SessionError {
    fn from(e: KeyError) -> Self {
        SessionError::Address(e)
    }
}

impl From<FrameError> for SessionError {
    fn from(e: FrameError) -> Self {
        SessionError::Frame(e)
    }
}

impl From<ZlibError> for SessionError {
    fn from(e: ZlibError) -> Self {
        SessionError::Compressed(e)
    }
}

/// Both streams of one connection.
pub struct Session {
    tx: Rc4,
    rx: Rc4,
    tx_key: Vec<u8>,
    rx_key: Vec<u8>,
}

impl Session {
    /// A session whose two directions share one key.
    pub fn new(key: &[u8]) -> Result<Self, SessionError> {
        Self::new_with(key, key)
    }

    /// A session with independent send and receive streams.
    pub fn new_with(send_key: &[u8], recv_key: &[u8]) -> Result<Self, SessionError> {
        Ok(Session {
            tx: Rc4::new(send_key)?,
            rx: Rc4::new(recv_key)?,
            tx_key: send_key.to_vec(),
            rx_key: recv_key.to_vec(),
        })
    }

    /// A session keyed the way the client keys one: from this end's address and the peer's.
    pub fn for_peer(own_ip: &str, peer_ip: &str) -> Result<Self, SessionError> {
        let (send, recv) = stream_keys(own_ip, peer_ip)?;
        Self::new_with(&send, &recv)
    }

    /// The key this session enciphers with.
    pub fn tx_key(&self) -> &[u8] {
        &self.tx_key
    }

    /// The key this session deciphers with.
    pub fn rx_key(&self) -> &[u8] {
        &self.rx_key
    }

    /// Build the wire form of one packet: header, then the body deflated when the type says
    /// compressed and enciphered.
    pub fn write(&mut self, kind: HeaderType, plaintext: &[u8]) -> Result<Vec<u8>, SessionError> {
        let wire_body = if crate::frame::body_is_compressed(kind) {
            deflate(plaintext)?
        } else {
            plaintext.to_vec()
        };
        let ciphertext = self.tx.apply(&wire_body);
        // `encode`, not `frame`: the body is already enciphered by this session's RC4 stream.
        Ok(encode(kind, &ciphertext)?)
    }

    /// Read one packet. Returns `Ok(None)` and consumes nothing — neither bytes nor keystream —
    /// when the buffer does not hold a whole packet.
    pub fn read(&mut self, buf: &[u8]) -> Result<Option<(Message, usize)>, SessionError> {
        let Some((frame, used)) = split(buf)? else {
            return Ok(None);
        };
        let plain = self.rx.apply(frame.body);
        let body = if crate::frame::body_is_compressed(frame.kind) {
            inflate(&plain)?
        } else {
            plain
        };
        Ok(Some((Message { kind: frame.kind, body }, used)))
    }
}
