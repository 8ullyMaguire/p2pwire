//! `org.filetopia.core.network.Base` — the constant table every other Filetopia class reads.
//!
//! Values are from `javap -p -constants Base.class` against the shipping client
//! (`lib/FTCore.jar`, 2025-03-29). The table has **gaps**: `CT_7` and `CT_13` are not declared,
//! and `SR_` values cluster (100–109, 111, 150, 155, 159, 160, 168, 569). Those gaps are part
//! of the artefact, not an omission here.

/// `Base.CoreVersion` — the literal string `"FX 0.7"`.
pub const CORE_VERSION: &str = "FX 0.7";

/// `Base.BC_MAXREQSIZE` — the largest request body the client will handle.
pub const BC_MAXREQSIZE: u32 = 65536;

/// `Base.BC_MAXBUFSIZE` — larger than [`BC_MAXREQSIZE`]; the buffer is not the request limit.
pub const BC_MAXBUFSIZE: u32 = 131_072;

/// `Base.MAXQUEUEBLOCK`.
pub const MAXQUEUEBLOCK: u32 = 4096;

/// `Base.CT_*` — what a connection is for. Note there is no 7 and no 13.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConnectionType {
    /// `CT_USER_REG` = 1
    UserReg = 1,
    /// `CT_REG_NET` = 2
    RegNet = 2,
    /// `CT_1LN_NET` = 3
    SingleNet = 3,
    /// `CT_SUBNET` = 4
    Subnet = 4,
    /// `CT_NODE` = 5
    Node = 5,
    /// `CT_FILE` = 6
    File = 6,
    /// `CT_CHAT` = 8
    Chat = 8,
    /// `CT_SEARCH` = 9
    Search = 9,
    /// `CT_WEB` = 10
    Web = 10,
    /// `CT_PROXY` = 11
    Proxy = 11,
    /// `CT_REG_BACKUP` = 12
    RegBackup = 12,
    /// `CT_1INSTANCE` = 14
    OneInstance = 14,
    /// `CT_AUDIO` = 15
    Audio = 15,
    /// `CT_VIDEO` = 16
    Video = 16,
}

impl ConnectionType {
    pub fn from_u16(v: u16) -> Option<Self> {
        use ConnectionType::*;
        Some(match v {
            1 => UserReg,
            2 => RegNet,
            3 => SingleNet,
            4 => Subnet,
            5 => Node,
            6 => File,
            8 => Chat,
            9 => Search,
            10 => Web,
            11 => Proxy,
            12 => RegBackup,
            14 => OneInstance,
            15 => Audio,
            16 => Video,
            _ => return None,
        })
    }

    pub fn as_u16(self) -> u16 {
        self as u16
    }
}

/// `Base.SR_*` — what the server answers with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ServerResponse {
    /// `SR_COMMAND` = 100
    Command = 100,
    /// `SR_WHO` = 101
    Who = 101,
    /// `SR_ROUTE` = 102
    Route = 102,
    /// `SR_KEY2` = 103
    Key2 = 103,
    /// `SR_LOGGED` = 104
    Logged = 104,
    /// `SR_READY` = 105
    Ready = 105,
    /// `SR_ABORT` = 106
    Abort = 106,
    /// `SR_ACK` = 107
    Ack = 107,
    /// `SR_END` = 108
    End = 108,
    /// `SR_CONNECT` = 109
    Connect = 109,
    /// `SR_BUFFER` = 111 — note 110 is not declared.
    Buffer = 111,
    /// `SR_MESSAGE` = 150
    Message = 150,
    /// `SR_ERROR` = 155 — declared before `Redirect` in value, after it in source order.
    Error = 155,
    /// `SR_DUMMY` = 159
    Dummy = 159,
    /// `SR_REDIRECT` = 160
    Redirect = 160,
    /// `SR_GUARDED` = 168
    Guarded = 168,
    /// `SR_QUIT` = 569 — eleven times `SR_READY`, which is why the code encoding below is two
    /// characters and not one.
    Quit = 569,
}

impl ServerResponse {
    pub fn from_u16(v: u16) -> Option<Self> {
        use ServerResponse::*;
        Some(match v {
            100 => Command,
            101 => Who,
            102 => Route,
            103 => Key2,
            104 => Logged,
            105 => Ready,
            106 => Abort,
            107 => Ack,
            108 => End,
            109 => Connect,
            111 => Buffer,
            150 => Message,
            155 => Error,
            159 => Dummy,
            160 => Redirect,
            168 => Guarded,
            569 => Quit,
            _ => return None,
        })
    }

    pub fn as_u16(self) -> u16 {
        self as u16
    }
}

/// `Base.SC_*` — the four server failure codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ServerCode {
    /// `SC_UNKNOWN_CLIENT` = 400
    UnknownClient = 400,
    /// `SC_AUTH_FAILED` = 403
    AuthFailed = 403,
    /// `SC_ABORT` = 404
    Abort = 404,
    /// `SC_INTERNAL_ERROR` = 500
    InternalError = 500,
}

impl ServerCode {
    pub fn from_u16(v: u16) -> Option<Self> {
        use ServerCode::*;
        Some(match v {
            400 => UnknownClient,
            403 => AuthFailed,
            404 => Abort,
            500 => InternalError,
            _ => return None,
        })
    }

    pub fn as_u16(self) -> u16 {
        self as u16
    }
}

/// A code could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestCodeError {
    /// `decodeRequest` reads `charAt(0)` and `charAt(1)` with no length check, so a one-character
    /// string raises `StringIndexOutOfBoundsException`. This crate names it instead.
    ShortCode { len: usize },
}

impl core::fmt::Display for RequestCodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            RequestCodeError::ShortCode { len } => {
                write!(f, "a Filetopia request code is two characters, got {len}")
            }
        }
    }
}

impl std::error::Error for RequestCodeError {}

/// `Base.codeRequest(int)` — **not** a name table, a two-character number encoder.
///
/// ```text
/// return new String(new char[]{ (char)(48 + n / 100), (char)(48 + n % 100) });
/// ```
///
/// `n % 100` is not reduced to a digit, so the second character runs over `48..=147` — `':'`,
/// `';'`, letters, `'{'`… and then the **C1 control block** `0x7f..=0x93`. Only values whose
/// `n % 100 < 10` produce a two-digit string. This is why [`SR_QUIT`](ServerResponse::Quit)
/// 569 encodes as `"5u"`, and why any transport that filters control characters will mangle
/// most codes.
pub fn code_request(n: u16) -> [char; 2] {
    let hi = 48u32 + (n as u32) / 100;
    let lo = 48u32 + (n as u32) % 100;
    // Java chars are u16; both terms are ≤ 48 + 655 = 703, so the casts cannot truncate.
    [char::from_u32(hi).unwrap_or('\u{fffd}'), char::from_u32(lo).unwrap_or('\u{fffd}')]
}

/// `Base.codeRequest` as a `String`.
pub fn code_request_string(n: u16) -> String {
    code_request(n).iter().collect()
}

/// `Base.decodeRequest(String)`.
///
/// ```text
/// if (s.isEmpty()) return 0;
/// return (s.charAt(0) - 48) * 100 + (s.charAt(1) - 48);
/// ```
///
/// The empty string is **0**, not an error. A one-character string throws in Java; this returns
/// [`RequestCodeError::ShortCode`]. Round-trips with [`code_request`] for every `u16`.
pub fn decode_request(s: &str) -> Result<u16, RequestCodeError> {
    let chars: Vec<char> = s.chars().collect();
    if chars.is_empty() {
        return Ok(0);
    }
    if chars.len() < 2 {
        return Err(RequestCodeError::ShortCode { len: chars.len() });
    }
    let hi = chars[0] as i32 - 48;
    let lo = chars[1] as i32 - 48;
    Ok(((hi * 100 + lo) & 0xffff) as u16)
}
