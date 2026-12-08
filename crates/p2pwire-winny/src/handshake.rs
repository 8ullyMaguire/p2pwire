//! Tags 0, 1 and 2 — the opening sequence of a Winny connection.
//!
//! `mf_CMainControl_0690` (`71/CMainControl.cpp:3712`) sends, in order:
//!
//! ```text
//! local_01 = 'a';
//! mf_CMainControl_0370(arg_0, &local_01, 1);      // a bare 'a', no tag
//!
//! local_02 = local_12 + 1;  local_12[0] = 0;
//! *((int *)local_02) = 12710;
//! sprintf(local_02+4, "Winny Ver2.0b1    ");
//! CRC4 local_00; local_00.setupkey("98789asj");
//! local_00.crypter(local_12+1, 20);
//! mf_CMainControl_0370(arg_0, local_12, 21);
//!
//! local_12[0] = 1;  *((float *)local_04) = (float)m_int_linespeed_;
//! mf_CMainControl_0370(arg_0, local_12, 5);
//!
//! local_12[0] = 2;  *local_05 = 0|1|2; ...
//! mf_CMainControl_0370(arg_0, local_12, 5);
//! ```
//!
//! The receiver's tag-0 branch (`:4052`) decrypts the same twenty bytes under the same key
//! and requires a version in `12660..12900` or `20000..21000` and a banner beginning
//! `"Winny Ver2.0"`. **`CRC4` is plain RC4 under its class name** — the same finding as the
//! filename field's cipher, so [`crate::Rc4`] is used rather than a second implementation,
//! except that the two index bytes are per-instance state and a single instance must not be
//! reused across messages: the compiled cross-check below shows a reused one producing
//! garbage from the second message on.

use crate::{Rc4, WinnyError};

/// The opening message: a version and a banner, encrypted.
pub const TAG_HELLO: u8 = 0;
/// The flow-control message: a linespeed.
pub const TAG_LINESPEED: u8 = 1;
/// The flags message.
pub const TAG_OPFLAGS: u8 = 2;
/// Tag 0's body: four bytes of version and sixteen of banner.
pub const HELLO_BODY_LEN: usize = 20;
/// The RC4 key both ends use, from `setupkey("98789asj")`.
pub const HANDSHAKE_KEY: &[u8] = b"98789asj";
/// What `mf_CMainControl_0690` writes.
pub const VERSION: i32 = 12710;
/// The banner field: sixteen bytes, from `local_02+4` to the end of the twenty-byte body.
///
/// The `sprintf(local_02+4, "Winny Ver2.0b1    ")` writes **eighteen** bytes — see
/// [`BANNER_STR`] — so its last two land two bytes past the body, outside the message
/// `mf_CMainControl_0370` sends. The field's content is therefore the first sixteen bytes
/// of the banner and its four trailing spaces, and the message carries no other value.
pub const BANNER: [u8; 16] = *b"Winny Ver2.0b1  ";
/// Only this many banner bytes are compared by the receiver.
pub const BANNER_COMPARED: usize = 12;
/// The low end of the first accepted version window, inclusive.
pub const VERSION_MIN: i32 = 12_660;
/// The high end of the first window, exclusive.
pub const VERSION_MAX: i32 = 12_900;
/// The second window: `20000..21000`.
pub const VERSION_MIN_ALT: i32 = 20_000;
/// Its exclusive bound.
pub const VERSION_MAX_ALT: i32 = 21_000;
/// The banner field's length: sixteen bytes after the version word.
pub const HELLO_STR: usize = 16;
/// The banner's own length, `"Winny Ver2.0b1"` plus four spaces.
pub const BANNER_STR: usize = 18;

/// A tag-0 hello.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hello {
    /// The version word.
    pub version: i32,
    /// Sixteen bytes of banner.
    pub banner: [u8; HELLO_STR],
}

impl Default for Hello {
    fn default() -> Self {
        Hello {
            version: VERSION,
            banner: BANNER,
        }
    }
}

impl Hello {
    /// The writer's own message.
    pub fn new() -> Self {
        Self::default()
    }

    /// Twenty-eight bytes: the tag and the twenty encrypted ones.
    pub fn encode(&self) -> Vec<u8> {
        let mut body = [0u8; HELLO_BODY_LEN];
        body[..4].copy_from_slice(&self.version.to_le_bytes());
        body[4..].copy_from_slice(&self.banner);
        let mut rc4 = Rc4::new(HANDSHAKE_KEY);
        rc4.apply(&mut body);
        let mut out = Vec::with_capacity(HELLO_BODY_LEN + 1);
        out.push(TAG_HELLO);
        out.extend_from_slice(&body);
        out
    }

    /// Read one, decrypting under the same key.
    pub fn parse(bytes: &[u8]) -> Result<Hello, WinnyError> {
        if bytes.len() < HELLO_BODY_LEN + 1 {
            return Err(WinnyError::Truncated {
                need: HELLO_BODY_LEN + 1,
                got: bytes.len(),
            });
        }
        if bytes[0] != TAG_HELLO {
            return Err(WinnyError::WrongTag {
                want: TAG_HELLO,
                got: bytes[0],
            });
        }
        let mut body = [0u8; HELLO_BODY_LEN];
        body.copy_from_slice(&bytes[1..1 + HELLO_BODY_LEN]);
        let mut rc4 = Rc4::new(HANDSHAKE_KEY);
        rc4.apply(&mut body);
        let mut banner = [0u8; HELLO_STR];
        banner.copy_from_slice(&body[4..]);
        Ok(Hello {
            version: i32::from_le_bytes(body[..4].try_into().unwrap()),
            banner,
        })
    }

    /// Whether the receiver would keep the link open on this version.
    pub fn version_accepted(&self) -> bool {
        (self.version >= VERSION_MIN && self.version < VERSION_MAX)
            || (self.version >= VERSION_MIN_ALT && self.version < VERSION_MAX_ALT)
    }

    /// Whether the banner matches what the receiver compares: the first twelve bytes only.
    pub fn banner_matches(&self) -> bool {
        self.banner[..BANNER_COMPARED] == BANNER[..BANNER_COMPARED]
    }
}

/// A tag-1 linespeed.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Linespeed {
    /// `m_int_linespeed_` cast to `float`.
    pub bytes_per_sec: f32,
}

impl Linespeed {
    /// Five bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(5);
        out.push(TAG_LINESPEED);
        out.extend_from_slice(&self.bytes_per_sec.to_le_bytes());
        out
    }

    /// Read one.
    pub fn parse(bytes: &[u8]) -> Result<Linespeed, WinnyError> {
        if bytes.len() < 5 {
            return Err(WinnyError::Truncated {
                need: 5,
                got: bytes.len(),
            });
        }
        if bytes[0] != TAG_LINESPEED {
            return Err(WinnyError::WrongTag {
                want: TAG_LINESPEED,
                got: bytes[0],
            });
        }
        Ok(Linespeed {
            bytes_per_sec: f32::from_le_bytes(bytes[1..5].try_into().unwrap()),
        })
    }
}

/// A tag-2 flags message: the link kind and three booleans.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OpeningFlags {
    /// 0 = not a transfer link, 1 = a link, 2 = a BBS node.
    pub link: u8,
    /// `bool(m_optflag_notConnected)` or 1 for a BBS node.
    pub flag1: u8,
    /// `bool(m_flgUnknown_7F)`.
    pub flag2: u8,
    /// `bool(m_flgIsBBSNode_8)`.
    pub flag3: u8,
}

impl OpeningFlags {
    /// Five bytes.
    pub fn encode(&self) -> Vec<u8> {
        vec![TAG_OPFLAGS, self.link, self.flag1, self.flag2, self.flag3]
    }

    /// Read one.
    pub fn parse(bytes: &[u8]) -> Result<OpeningFlags, WinnyError> {
        if bytes.len() < 5 {
            return Err(WinnyError::Truncated {
                need: 5,
                got: bytes.len(),
            });
        }
        if bytes[0] != TAG_OPFLAGS {
            return Err(WinnyError::WrongTag {
                want: TAG_OPFLAGS,
                got: bytes[0],
            });
        }
        Ok(OpeningFlags {
            link: bytes[1],
            flag1: bytes[2],
            flag2: bytes[3],
            flag3: bytes[4],
        })
    }
}
