//! Winny's transport framing and stream cipher.
//!
//! Winny's original source is closed and no specification was published. The
//! artefact is `loadletter/Winny-p2p` revision 0.1 (`71/CHost.cpp`), a C++
//! reimplementation written from technical analysis. Its readme says it aims to
//! build a binary that matches Winny 2.x (6.6 / 7.0 / 7.1) and that unknown
//! regions remain, so this crate's claims are cited to a decompiled function and
//! are tiered DERIVED, never MEASURED — no Winny node was contacted.
//!
//! ## The four functions that fix the framing
//!
//! `CHost::mf_CHost_0160` — the first send of a direction writes two
//! `(char)(rand()%256)` bytes, then `memcpy(..., m_cryptseed_send, 4)`, then
//! encrypts. Those six bytes are the only plaintext a direction ever sends.
//!
//! `CHost::mf_CHost_0150` — `mf_CHost_0080(local_00, m_pRecvbuf, 4)` decrypts a
//! four-byte `int` length, `mf_CHost_0080(arg_0, m_pRecvbuf + 4, local_01)`
//! decrypts that many payload bytes, and the buffer is retired with
//! `m_buflen_recvbuf -= local_01 + 4`. **The prefix counts the payload only.**
//!
//! `CHost::mf_CHost_0120` — "is a whole message present": decrypts the same four
//! bytes on a *copy* of the cipher state (`mf_CHost_0090`) and tests
//! `len + 4 <= m_buflen_recvbuf`, which is the same convention from the other
//! side and the reason the peek does not disturb the keystream.
//!
//! `CHost::mf_CHost_0060` / `mf_CHost_0030` — the key schedule, in both
//! directions, opening with `local_00 = strlen(arg_0)`.
//!
//! ## The cipher
//!
//! `mf_CHost_0060` fills `S[i] = i`, repeats the key over 256 bytes, and runs the
//! classic RC4 KSA (`j += key[i] + S[i]; swap(S[i], S[j])`). `mf_CHost_0070` is
//! the classic PRGA (`i += 1; j += S[i]; swap; return S[S[i]+S[j]]`), and
//! `mf_CHost_0080` XORs its output with the data. So the stream cipher is RC4,
//! keyed by the direction's four-byte seed.
//!
//! ## The quirk that follows from `strlen`
//!
//! The seed is four raw bytes, and the caller writes a NUL at `+4` before
//! scheduling the key. `strlen` therefore stops at the first zero **inside** the
//! seed: a seed of `[0x11, 0x00, 0x33, 0x44]` is the one-byte key `[0x11]`, and a
//! seed beginning `0x00` is a zero-length key whose schedule still fills its key
//! array by re-reading `arg_0[0]` — the terminator — giving an all-zero key.
//! Both peers derive it the same way because both call `strlen`, so this is
//! interoperation, not a bug to fix. Two seeds that differ only after their first
//! zero are the same connection key.
//!
//! ## Where this crate is stricter
//!
//! `mf_CHost_0150` guards with `m_buflen_recvbuf >= local_01` (not `+ 4`) and its
//! `memcpy` of the remainder reads four bytes past the payload it just consumed.
//! This crate requires `len + 4 <= available` and never reads past the buffer.

#![forbid(unsafe_code)]

/// Two random bytes followed by the four-byte seed.
pub const PREAMBLE_LEN: usize = 6;

/// The encrypted stream's length prefix: a little-endian `int` that counts the
/// payload and not itself.
pub const LENGTH_PREFIX: usize = 4;

/// `m_allocsize_recvbuf <= 0x00400000` — the receive buffer ceiling.
pub const MAX_BUFFER: usize = 0x0040_0000;

/// `recv(local_02, gbuf20000_r1, 0x0001FFFC, 0)` — the size of one read.
pub const RECV_CHUNK: usize = 0x0001_FFFC;

pub mod bbsport;
pub mod bucket;
pub mod cacheblock;
pub mod control;
pub mod filename;
pub mod handshake;
pub mod hashref;
pub mod hashverdict;
pub mod indirectrequest;
pub mod keyannounce;
pub mod query;
pub mod querybroadcast;
pub mod referral;
pub mod rendezvous;
pub mod selfintroduction;
pub mod text;
pub mod uploadblock;

pub use query::{
    masked_addr, HostEntry, KeyEntry, Query, ADDRESS_MASK, KEEP_MAX_FLAG12, QUERY_TAG,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WinnyError {
    /// A frame declared a payload larger than [`MAX_BUFFER`].
    LengthTooLarge { got: usize },
    /// A bare filename field carries no checksum, and so no key: it cannot be decoded.
    UnkeyedField,
    /// A body was shorter than the dispatcher's floor, so the artefact would have dropped
    /// it before any handler saw it.
    BelowGuard {
        /// The floor the branch checks.
        need: usize,
        /// The body's length.
        got: usize,
    },
    /// A payload the artefact never sends: the writer's gate is `local_10 > 16`.
    EmptyBlock {
        /// The payload's length.
        got: usize,
    },
    /// A tail shorter than the digest the handler reads out of it.
    ShortTail {
        /// The digest's length.
        need: usize,
        /// The tail that arrived.
        got: usize,
    },
    /// A tag the artefact writes but never dispatches: no handler exists for it.
    NoReader {
        /// The tag that arrived.
        tag: u8,
    },
    /// A port the receiver would refuse: zero, or above its 32767 bound.
    BadPort {
        /// The port offered.
        port: u32,
    },
    /// A field exceeded the buffer its writer copies it into.
    TooLong {
        /// The most the writer's buffer holds.
        limit: usize,
        /// What was offered.
        got: usize,
    },
    /// A name field of the given length carried no NUL terminator, so a reader taking it
    /// as a C string would run past the field.
    UnterminatedName {
        /// The field's length in bytes.
        field: usize,
    },
    /// A body began with a different message tag than the type expects.
    WrongTag {
        /// The tag the type reads.
        want: u8,
        /// The tag that arrived.
        got: u8,
    },
    /// A hash rendered as text was not thirty-two hex characters.
    BadHashText {
        /// How many bytes the text was.
        len: usize,
    },
    /// A key reference was not `'%'` followed by thirty-two hex characters.
    BadHashRef {
        /// How many bytes the reference was.
        len: usize,
    },
    /// A body ended before a field it declared could be read.
    Truncated {
        /// How many bytes the field needed.
        need: usize,
        /// How many were left.
        got: usize,
    },
}

impl core::fmt::Display for WinnyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            WinnyError::LengthTooLarge { got } => {
                write!(f, "declared payload {got} exceeds the {MAX_BUFFER}-byte buffer ceiling")
            }
            WinnyError::BadHashText { len } => {
                write!(f, "a hash renders as 32 hex characters, this one is {len} bytes")
            }
            WinnyError::BadHashRef { len } => {
                write!(f, "a key reference is '%' plus 32 hex characters, this one is {len} bytes")
            }
            WinnyError::BelowGuard { need, got } => {
                write!(f, "body of {got} bytes is below the dispatcher's floor of {need}")
            }
            WinnyError::EmptyBlock { got } => {
                write!(f, "a {got}-byte payload: the writer's gate is local_10 > 16")
            }
            WinnyError::ShortTail { need, got } => {
                write!(f, "a {got}-byte tail, but the handler reads a {need}-byte digest from it")
            }
            WinnyError::NoReader { tag } => {
                write!(f, "tag {tag} has no handler in the dispatcher")
            }
            WinnyError::BadPort { port } => {
                write!(f, "port {port} is outside 1..=32767")
            }
            WinnyError::TooLong { limit, got } => {
                write!(f, "{got} bytes overflows a {limit}-byte buffer")
            }
            WinnyError::UnterminatedName { field } => {
                write!(f, "a {field}-byte name field has no terminator")
            }
            WinnyError::WrongTag { want, got } => {
                write!(f, "expected tag {want}, found {got}")
            }
            WinnyError::UnkeyedField => {
                write!(f, "a bare filename field carries no checksum and so no key")
            }
            WinnyError::Truncated { need, got } => {
                write!(f, "a field needs {need} bytes, {got} remain")
            }
        }
    }
}

impl std::error::Error for WinnyError {}

/// RC4 as `CHost::mf_CHost_0060` and `mf_CHost_0070` implement it.
#[derive(Debug, Clone)]
pub struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    /// Schedule a key from a seed. The key is the seed up to its first zero byte,
    /// because the reference takes the length from `strlen`; a zero-length key
    /// still runs the schedule over a zero byte, exactly as `arg_0[0]` reads the
    /// terminator there.
    pub fn new(seed: &[u8]) -> Self {
        let keylen = seed.iter().position(|&b| b == 0).unwrap_or(seed.len());
        // The `keylen == 0` arm exists only to avoid a modulo by zero: when the
        // seed starts with a zero, `seed[0]` *is* that zero, so choosing the
        // literal 0 and choosing `seed[0]` are the same key. A mutation that
        // swaps them is equivalent and cannot be caught by a test.
        let key_byte = |i: usize| -> u8 {
            if keylen == 0 {
                0
            } else {
                seed[i % keylen]
            }
        };

        let mut s = [0u8; 256];
        for (i, slot) in s.iter_mut().enumerate() {
            *slot = i as u8;
        }
        let mut j: u8 = 0;
        for i in 0..256 {
            j = j
                .wrapping_add(key_byte(i))
                .wrapping_add(s[i]);
            s.swap(i, j as usize);
        }
        Rc4 { s, i: 0, j: 0 }
    }

    /// One PRGA step, the value `mf_CHost_0070` returns.
    fn next_byte(&mut self) -> u8 {
        self.i = self.i.wrapping_add(1);
        self.j = self.j.wrapping_add(self.s[self.i as usize]);
        self.s.swap(self.i as usize, self.j as usize);
        let k = self.s[self.i as usize].wrapping_add(self.s[self.j as usize]);
        self.s[k as usize]
    }

    /// `mf_CHost_0080` — XOR the keystream over the buffer, advancing the state.
    pub fn apply(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            *b ^= self.next_byte();
        }
    }
}

/// The sending half of one direction.
#[derive(Debug, Clone)]
pub struct Encoder {
    filler: [u8; 2],
    seed: [u8; 4],
    rc4: Rc4,
    began: bool,
}

impl Encoder {
    pub fn new(seed: [u8; 4], filler: [u8; 2]) -> Self {
        let rc4 = Rc4::new(&seed);
        Encoder { filler, seed, rc4, began: false }
    }

    /// The six plaintext bytes `mf_CHost_0160` writes before its first frame.
    /// Returns them once; later calls return nothing.
    pub fn begin(&mut self) -> Vec<u8> {
        if self.began {
            return Vec::new();
        }
        self.began = true;
        let mut out = Vec::with_capacity(PREAMBLE_LEN);
        out.extend_from_slice(&self.filler);
        out.extend_from_slice(&self.seed);
        out
    }

    /// One frame: the encrypted little-endian payload length, then the encrypted
    /// payload. The keystream continues across frames.
    pub fn push(&mut self, payload: &[u8]) -> Result<Vec<u8>, WinnyError> {
        if !self.began {
            self.begin();
        }
        let len = payload.len();
        let mut frame = Vec::with_capacity(LENGTH_PREFIX + len);
        frame.extend_from_slice(&(len as u32).to_le_bytes());
        frame.extend_from_slice(payload);
        self.rc4.apply(&mut frame);
        Ok(frame)
    }
}

/// The receiving half of one direction: the preamble, then the decrypted stream.
#[derive(Debug, Clone, Default)]
pub struct Decoder {
    preamble: Vec<u8>,
    seed: Option<[u8; 4]>,
    rc4: Option<Rc4>,
    /// Decrypted bytes not yet handed out as a message.
    pending: Vec<u8>,
}

impl Decoder {
    pub fn new() -> Self {
        Decoder::default()
    }

    /// The four-byte seed once all six preamble bytes have arrived.
    pub fn seed(&self) -> Option<[u8; 4]> {
        self.seed
    }

    /// Feed raw bytes from the socket.
    ///
    /// Decrypting as bytes arrive is equivalent to the reference's
    /// decrypt-at-drain: it is a stream cipher consumed in order, and `mf_CHost_0120`
    /// peeks on a copy of the state only so that it can look without consuming.
    pub fn feed(&mut self, bytes: &[u8]) {
        let mut rest = bytes;
        if self.rc4.is_none() {
            let need = PREAMBLE_LEN - self.preamble.len();
            let take = need.min(rest.len());
            self.preamble.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
            if self.preamble.len() < PREAMBLE_LEN {
                return;
            }
            let mut seed = [0u8; 4];
            seed.copy_from_slice(&self.preamble[2..6]);
            self.seed = Some(seed);
            self.rc4 = Some(Rc4::new(&seed));
        }
        let mut plain = rest.to_vec();
        if let Some(rc4) = self.rc4.as_mut() {
            rc4.apply(&mut plain);
        }
        self.pending.extend_from_slice(&plain);
    }

    /// Take the next complete message, or `None` if the rest has not arrived.
    pub fn next_message(&mut self) -> Result<Option<Vec<u8>>, WinnyError> {
        if self.pending.len() < LENGTH_PREFIX {
            return Ok(None);
        }
        let len = u32::from_le_bytes([
            self.pending[0],
            self.pending[1],
            self.pending[2],
            self.pending[3],
        ]) as usize;
        if len > MAX_BUFFER {
            return Err(WinnyError::LengthTooLarge { got: len });
        }
        if self.pending.len() < LENGTH_PREFIX + len {
            return Ok(None);
        }
        let payload = self.pending[LENGTH_PREFIX..LENGTH_PREFIX + len].to_vec();
        self.pending.drain(..LENGTH_PREFIX + len);
        Ok(Some(payload))
    }
}