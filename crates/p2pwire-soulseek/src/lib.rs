//! Soulseek's wire protocol, from Nicotine+'s `SLSKPROTOCOL.md`.
//!
//! Three different framings share one protocol, and mixing them up is the classic
//! first bug:
//!
//! ```text
//! server message   uint32 LE length | uint32 LE code | payload
//! peer message     uint32 LE length | uint32 LE code | payload
//! peer-init        uint32 LE length | uint8 code     | payload
//! ```
//!
//! The **length counts the code and the payload, but not itself**. Peer-init's code is
//! one byte while the other two are four, so a client that reads a `u32` code after
//! every length desynchronises on the very first peer-init message.
//!
//! Integers are little-endian throughout, and a string is `uint32` length then bytes —
//! which means an empty string is still 4 bytes, not 0. A payload can also be
//! **zlib-compressed**, always flagged by a `1` byte after the length where the
//! uncompressed form has `0`; see [`file_search_response`].
//!
//! What ships: the framing, the login handshake, peer connection negotiation
//! (`ConnectToPeer`, `PeerInit`, `PierceFireWall`), and the file-search response with
//! its attributes. Not here: the distributed-search network, browse/shares, transfers
//! and chat. `tests/claims.rs` names each of those as UNVERIFIED.

pub mod inflate;

/// Little-endian `uint32` and friends, so every read checks its bounds.
pub mod read {
    /// Why a field could not be read.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ReadError {
        /// The buffer ended before the field did.
        UnexpectedEnd {
            /// How many bytes were needed.
            want: usize,
            /// How many were left.
            got: usize,
        },
        /// A string's declared length ran past the payload.
        StringOverrun {
            /// The declared length.
            len: usize,
            /// The bytes actually remaining.
            got: usize,
        },
        /// The string was not UTF-8.
        NotUtf8,
    }

    impl std::fmt::Display for ReadError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                ReadError::UnexpectedEnd { want, got } => {
                    write!(f, "needed {want} bytes, {got} left")
                }
                ReadError::StringOverrun { len, got } => {
                    write!(f, "string claims {len} bytes, {got} left")
                }
                ReadError::NotUtf8 => write!(f, "string is not UTF-8"),
            }
        }
    }

    impl std::error::Error for ReadError {}

    /// A cursor over a payload.
    pub struct Reader<'a> {
        buf: &'a [u8],
        at: usize,
    }

    impl<'a> Reader<'a> {
        pub fn new(buf: &'a [u8]) -> Reader<'a> {
            Reader { buf, at: 0 }
        }

        /// How many bytes are left.
        pub fn remaining(&self) -> usize {
            self.buf.len() - self.at
        }

        /// Whether the whole payload has been consumed.
        pub fn is_empty(&self) -> bool {
            self.remaining() == 0
        }

        fn take(&mut self, n: usize) -> Result<&'a [u8], ReadError> {
            if self.remaining() < n {
                return Err(ReadError::UnexpectedEnd {
                    want: n,
                    got: self.remaining(),
                });
            }
            let out = &self.buf[self.at..self.at + n];
            self.at += n;
            Ok(out)
        }

        pub fn u8(&mut self) -> Result<u8, ReadError> {
            Ok(self.take(1)?[0])
        }

        pub fn u16(&mut self) -> Result<u16, ReadError> {
            let b = self.take(2)?;
            Ok(u16::from_le_bytes([b[0], b[1]]))
        }

        pub fn u32(&mut self) -> Result<u32, ReadError> {
            let b = self.take(4)?;
            Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        }

        pub fn u64(&mut self) -> Result<u64, ReadError> {
            let b = self.take(8)?;
            Ok(u64::from_le_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ]))
        }

        /// A `bool` is one byte, and any non-zero value is true — not just `1`.
        pub fn bool(&mut self) -> Result<bool, ReadError> {
            Ok(self.u8()? != 0)
        }

        /// A length-prefixed string.
        ///
        /// The prefix is a `uint32`, so a payload that claims 4 GiB fails with
        /// `StringOverrun` rather than allocating.
        pub fn string(&mut self) -> Result<String, ReadError> {
            let len = self.u32()? as usize;
            if self.remaining() < len {
                return Err(ReadError::StringOverrun {
                    len,
                    got: self.remaining(),
                });
            }
            let bytes = self.take(len)?;
            String::from_utf8(bytes.to_vec()).map_err(|_| ReadError::NotUtf8)
        }

        /// A length-prefixed byte string, for data that is not text.
        pub fn bytes(&mut self) -> Result<Vec<u8>, ReadError> {
            let len = self.u32()? as usize;
            if self.remaining() < len {
                return Err(ReadError::StringOverrun {
                    len,
                    got: self.remaining(),
                });
            }
            Ok(self.take(len)?.to_vec())
        }
    }
}

/// Little-endian writers.
pub mod write {
    /// Append a `u8`.
    pub fn u8(out: &mut Vec<u8>, v: u8) {
        out.push(v);
    }

    /// Append a `u16` little-endian.
    pub fn u16(out: &mut Vec<u8>, v: u16) {
        out.extend_from_slice(&v.to_le_bytes());
    }

    /// Append a `u32` little-endian.
    pub fn u32(out: &mut Vec<u8>, v: u32) {
        out.extend_from_slice(&v.to_le_bytes());
    }

    /// Append a `u64` little-endian.
    pub fn u64(out: &mut Vec<u8>, v: u64) {
        out.extend_from_slice(&v.to_le_bytes());
    }

    /// Append a `bool` as one byte.
    pub fn bool(out: &mut Vec<u8>, v: bool) {
        out.push(u8::from(v));
    }

    /// Append a length-prefixed string.
    pub fn string(out: &mut Vec<u8>, s: &str) {
        u32(out, s.len() as u32);
        out.extend_from_slice(s.as_bytes());
    }

    /// Append a length-prefixed byte string.
    pub fn bytes(out: &mut Vec<u8>, b: &[u8]) {
        u32(out, b.len() as u32);
        out.extend_from_slice(b);
    }
}

/// Errors from framing or a typed message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlskError {
    /// Fewer bytes than the length prefix says.
    Incomplete {
        /// The length the frame declares.
        want: usize,
        /// How many bytes were available.
        got: usize,
    },
    /// The frame length is below the minimum for its kind (the code's own size).
    FrameTooShort,
    /// A payload field could not be read.
    Field(read::ReadError),
    /// A message whose code has a typed body got one that does not parse.
    Body(String),
    /// zlib decompression failed.
    Zlib(String),
}

impl std::fmt::Display for SlskError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SlskError::Incomplete { want, got } => write!(f, "frame needs {want} bytes, {got} present"),
            SlskError::FrameTooShort => write!(f, "frame is shorter than its code"),
            SlskError::Field(e) => write!(f, "field: {e}"),
            SlskError::Body(s) => write!(f, "{s}"),
            SlskError::Zlib(s) => write!(f, "zlib: {s}"),
        }
    }
}

impl std::error::Error for SlskError {}

impl From<read::ReadError> for SlskError {
    fn from(e: read::ReadError) -> SlskError {
        SlskError::Field(e)
    }
}

/// Which framing a message uses. They differ only in the code's width, but that one
/// byte is enough to desynchronise a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// Server messages: 4-byte code.
    Server,
    /// Peer messages: 4-byte code.
    Peer,
    /// Peer-init messages: **1-byte** code.
    PeerInit,
}

impl Framing {
    /// The size of the code field for this framing.
    pub fn code_len(self) -> usize {
        match self {
            Framing::Server | Framing::Peer => 4,
            Framing::PeerInit => 1,
        }
    }
}

/// One framed message: its code and its payload, with the code still uninterpreted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub code: u32,
    pub payload: Vec<u8>,
}

/// Split one frame off the front of `buf`.
///
/// `Ok(None)` means the frame is not complete yet. The returned count includes the
/// 4-byte length prefix, so a caller can advance a stream cursor by it.
pub fn frame(buf: &[u8], framing: Framing) -> Result<Option<(Frame, usize)>, SlskError> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let total = 4 + len;
    if buf.len() < total {
        return Ok(None);
    }
    let body = &buf[4..total];
    let code_len = framing.code_len();
    if body.len() < code_len {
        return Err(SlskError::FrameTooShort);
    }
    let code = match framing {
        Framing::PeerInit => body[0] as u32,
        _ => u32::from_le_bytes([body[0], body[1], body[2], body[3]]),
    };
    Ok(Some((
        Frame {
            code,
            payload: body[code_len..].to_vec(),
        },
        total,
    )))
}

/// Build an unframed body (`code` plus payload) into a whole frame.
pub fn frame_message(framing: Framing, code: u32, payload: &[u8]) -> Vec<u8> {
    let code_len = framing.code_len();
    let len = code_len + payload.len();
    let mut out = Vec::with_capacity(4 + len);
    write::u32(&mut out, len as u32);
    match framing {
        Framing::PeerInit => write::u8(&mut out, code as u8),
        _ => write::u32(&mut out, code),
    }
    out.extend_from_slice(payload);
    out
}

/// Server message code 1, Login. Sent by the client right after connecting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
    pub major_version: u32,
    /// MD5 of `username + password` as a **lowercase hex string** — the string itself is
    /// sent, length-prefixed, not the 16 raw bytes. A client that sends the raw digest
    /// produces a frame 16 bytes short and the server rejects the login.
    pub checksum: String,
    pub minor_version: u32,
}

impl LoginRequest {
    /// The checksum the server expects for these credentials.
    ///
    /// The spec's own example: `username` + `password` hashes to
    /// `d51c9a7e9353746a6020f9602d452929`, and that hex text is what goes on the wire.
    pub fn md5_hex(username: &str, password: &str) -> String {
        let mut input = String::with_capacity(username.len() + password.len());
        input.push_str(username);
        input.push_str(password);
        md5_hex(input.as_bytes())
    }

    /// Build a login with the checksum computed.
    pub fn new(username: &str, password: &str, major: u32, minor: u32) -> LoginRequest {
        LoginRequest {
            username: username.to_string(),
            password: password.to_string(),
            major_version: major,
            checksum: LoginRequest::md5_hex(username, password),
            minor_version: minor,
        }
    }

    /// Serialise the payload (not the frame).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write::string(&mut out, &self.username);
        write::string(&mut out, &self.password);
        write::u32(&mut out, self.major_version);
        write::string(&mut out, &self.checksum);
        write::u32(&mut out, self.minor_version);
        out
    }

    /// Parse a login payload.
    pub fn parse(payload: &[u8]) -> Result<LoginRequest, SlskError> {
        let mut r = read::Reader::new(payload);
        Ok(LoginRequest {
            username: r.string()?,
            password: r.string()?,
            major_version: r.u32()?,
            checksum: r.string()?,
            minor_version: r.u32()?,
        })
    }
}

/// MD5 as lowercase hex, the form Soulseek sends.
pub fn md5_hex(input: &[u8]) -> String {
    let d = md5(input);
    let mut s = String::with_capacity(32);
    for b in d {
        s.push(char::from_digit((b >> 4) as u32, 16).unwrap());
        s.push(char::from_digit((b & 0xf) as u32, 16).unwrap());
    }
    s
}

/// MD5, so a checksum does not need a dependency for one call site.
///
/// RFC 1321. Soulseek's checksum is MD5 of the credentials, and the login is rejected
/// if it differs, so it has to be exact.
pub fn md5(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    let k: [u32; 64] = core::array::from_fn(|i| {
        ((i as f64 + 1.0).sin().abs() * 4_294_967_296.0) as u32
    });
    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    for chunk in msg.chunks_exact(64) {
        let m: [u32; 16] = core::array::from_fn(|i| {
            u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ])
        });
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let tmp = d;
            d = c;
            c = b;
            b = b.wrapping_add(
                a.wrapping_add(f)
                    .wrapping_add(k[i])
                    .wrapping_add(m[g])
                    .rotate_left(S[i]),
            );
            a = tmp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

/// Server message code 18, ConnectToPeer — the indirect-connection request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectToPeer {
    pub token: u32,
    pub username: String,
    /// `P`, `F` or `D`, see [`ConnectionType`].
    pub connection_type: String,
}

/// The connection type a peer connection is opened for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionType {
    /// `P` — peer to peer.
    PeerToPeer,
    /// `F` — file transfer.
    FileTransfer,
    /// `D` — distributed network.
    Distributed,
}

impl ConnectionType {
    /// The letter on the wire.
    pub fn letter(self) -> char {
        match self {
            ConnectionType::PeerToPeer => 'P',
            ConnectionType::FileTransfer => 'F',
            ConnectionType::Distributed => 'D',
        }
    }

    /// From the wire letter.
    pub fn from_letter(c: char) -> Option<ConnectionType> {
        Some(match c {
            'P' => ConnectionType::PeerToPeer,
            'F' => ConnectionType::FileTransfer,
            'D' => ConnectionType::Distributed,
            _ => return None,
        })
    }
}

impl ConnectToPeer {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write::u32(&mut out, self.token);
        write::string(&mut out, &self.username);
        write::string(&mut out, &self.connection_type);
        out
    }

    pub fn parse(payload: &[u8]) -> Result<ConnectToPeer, SlskError> {
        let mut r = read::Reader::new(payload);
        Ok(ConnectToPeer {
            token: r.u32()?,
            username: r.string()?,
            connection_type: r.string()?,
        })
    }
}

/// Peer-init code 1, PeerInit — opens a direct connection to a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerInit {
    pub username: String,
    pub connection_type: String,
    /// Always `0` today; historically the connection-verification token.
    pub token: u32,
}

impl PeerInit {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write::string(&mut out, &self.username);
        write::string(&mut out, &self.connection_type);
        write::u32(&mut out, self.token);
        out
    }

    pub fn parse(payload: &[u8]) -> Result<PeerInit, SlskError> {
        let mut r = read::Reader::new(payload);
        Ok(PeerInit {
            username: r.string()?,
            connection_type: r.string()?,
            token: r.u32()?,
        })
    }
}

/// Peer-init code 0, PierceFireWall — answers an indirect-connection request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PierceFireWall {
    pub token: u32,
}

impl PierceFireWall {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write::u32(&mut out, self.token);
        out
    }

    pub fn parse(payload: &[u8]) -> Result<PierceFireWall, SlskError> {
        let mut r = read::Reader::new(payload);
        Ok(PierceFireWall { token: r.u32()? })
    }
}

/// One file attribute: a code and a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attribute {
    /// 0 bitrate, 1 duration, 2 VBR, 4 sample rate, 5 bit depth.
    pub code: u32,
    pub value: u32,
}

/// One file in a search response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    /// The path, with `\` as the separator. SoulseekQt may prefix a randomized share
    /// root with `@@abcde`.
    pub path: String,
    pub size: u64,
    /// Deprecated: always empty in modern clients.
    pub extension: String,
    pub attributes: Vec<Attribute>,
}

/// Peer message code 9, FileSearchResponse.
///
/// The payload arrives **zlib-compressed** with a leading `1` byte standing where an
/// uncompressed form has `0`. Off-by-one in the flag is the difference between reading
/// a username and reading zlib magic as one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSearchResponse {
    pub username: String,
    pub token: u32,
    pub results: Vec<FileEntry>,
    pub slot_free: bool,
    pub upload_speed: u32,
    pub queue_length: u32,
    /// Two optional trailing groups. Old Soulseek NS omits the private-results count
    /// and older Nicotine+ omits the obsolete `0`, so a parser that insists on them
    /// rejects valid messages from real clients.
    pub private_results: Vec<FileEntry>,
    /// Whether the deprecated `unknown` field was present.
    pub had_unknown: bool,
}

/// Decompress a zlib stream.
///
/// Soulseek uses zlib, not gzip and not raw deflate; the two-byte zlib header is what
/// distinguishes them, and a parser that skips it produces garbage.
pub fn zlib_decompress(input: &[u8]) -> Result<Vec<u8>, SlskError> {
    // A minimal zlib/DEFLATE decoder: stored, fixed and dynamic Huffman blocks.
    crate::inflate::decompress(input)
}

/// Compress to zlib.
pub fn zlib_compress(input: &[u8]) -> Vec<u8> {
    crate::inflate::compress_stored(input)
}

impl FileSearchResponse {
    /// Serialise the payload in the order the spec lists, including the zlib flag.
    pub fn encode(&self) -> Vec<u8> {
        let mut plain = Vec::new();
        write::string(&mut plain, &self.username);
        write::u32(&mut plain, self.token);
        write::u32(&mut plain, self.results.len() as u32);
        for e in &self.results {
            encode_entry(&mut plain, e);
        }
        write::bool(&mut plain, self.slot_free);
        write::u32(&mut plain, self.upload_speed);
        write::u32(&mut plain, self.queue_length);
        write::u32(&mut plain, 0); // obsolete unknown
        write::u32(&mut plain, self.private_results.len() as u32);
        for e in &self.private_results {
            encode_entry(&mut plain, e);
        }
        let compressed = zlib_compress(&plain);
        let mut out = Vec::with_capacity(compressed.len() + 1);
        out.push(1);
        out.extend_from_slice(&compressed);
        out
    }

    /// Parse a payload, honouring the compression flag and the optional tail.
    pub fn parse(payload: &[u8]) -> Result<FileSearchResponse, SlskError> {
        let (compressed, body) = match payload.split_first() {
            Some((1, rest)) => (true, rest),
            Some((0, rest)) => (false, rest),
            Some((flag, _)) => {
                return Err(SlskError::Body(format!(
                    "compression flag must be 0 or 1, got {flag}"
                )))
            }
            None => return Err(SlskError::Body("empty payload".into())),
        };
        let plain = if compressed {
            zlib_decompress(body)?
        } else {
            body.to_vec()
        };

        let mut r = read::Reader::new(&plain);
        let username = r.string()?;
        let token = r.u32()?;
        let n = r.u32()? as usize;
        let mut results = Vec::with_capacity(n.min(1024));
        for _ in 0..n {
            results.push(decode_entry(&mut r)?);
        }
        let slot_free = r.bool()?;
        let upload_speed = r.u32()?;
        let queue_length = r.u32()?;

        // Optional tail, detected by what is left rather than assumed.
        let mut had_unknown = false;
        let mut private_results = Vec::new();
        if r.remaining() >= 4 {
            let _unknown = r.u32()?;
            had_unknown = true;
        }
        if r.remaining() >= 4 {
            let pn = r.u32()? as usize;
            for _ in 0..pn {
                private_results.push(decode_entry(&mut r)?);
            }
        }

        Ok(FileSearchResponse {
            username,
            token,
            results,
            slot_free,
            upload_speed,
            queue_length,
            private_results,
            had_unknown,
        })
    }
}

fn encode_entry(out: &mut Vec<u8>, e: &FileEntry) {
    write::u8(out, 1); // "code", always 1
    write::string(out, &e.path);
    write::u64(out, e.size);
    write::string(out, &e.extension);
    write::u32(out, e.attributes.len() as u32);
    for a in &e.attributes {
        write::u32(out, a.code);
        write::u32(out, a.value);
    }
}

fn decode_entry(r: &mut read::Reader<'_>) -> Result<FileEntry, SlskError> {
    let code = r.u8()?;
    // The spec: "Reject message if value is 0". Anything non-zero is treated as a file
    // entry, which is what real clients send.
    if code == 0 {
        return Err(SlskError::Body("file entry code 0 must reject the message".into()));
    }
    let path = r.string()?;
    let size = r.u64()?;
    let extension = r.string()?;
    let n = r.u32()? as usize;
    let mut attributes = Vec::with_capacity(n.min(64));
    for _ in 0..n {
        attributes.push(Attribute {
            code: r.u32()?,
            value: r.u32()?,
        });
    }
    Ok(FileEntry {
        path,
        size,
        extension,
        attributes,
    })
}
