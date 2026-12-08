//! Tag 17 — a NUL-terminated text body of variable length.
//!
//! ```text
//! /* mf_CMainControl_1400, `71/CMainControl.cpp:9885` */
//! char local_02[1024];
//! local_00 = local_02 + 1;
//! local_02[0] = 17;
//! strcpy(local_00, arg_0);
//! ... mf_CMainControl_0370(local_01, local_02, strlen(arg_0) + 1);
//! ```
//!
//! and the receiver (`:4219`):
//!
//! ```text
//! if (! (local_04!=17||local_03<128) ) {
//!     const char *tmp = ((struct_wk_0780 *)gbuf_recvbuf)->data;
//!     memcpy(gbuf_recvbuf, tmp, local_03);
//!     *(gbuf_recvbuf+local_03) = 0;
//!     mf_CMainControl_1390(arg_0, gbuf_recvbuf);
//! }
//! ```
//!
//! [`MIN_GUARD`] is 128 because that is the guard's floor, counted the way `local_03` counts:
//! **including the tag**, like every other branch in this dispatcher.
//!
//! **The writer does not send the terminator.** `mf_CMainControl_0370` copies `len` bytes
//! beginning at the tag, and the writer passes `strlen(arg_0) + 1` — the tag plus the text,
//! with the `strcpy`'s NUL left behind in `local_02`. So `"hello"` travels as
//! `11 68 65 6c 6c 6f`: six bytes, no terminator. That is what the receiver's
//! `*(gbuf_recvbuf + local_03) = 0` is for — it *adds* the terminator after `memcpy`ing the
//! body down over the tag, and it writes it one byte past the length the guard checked.
//! [`Text::encode`] omits the terminator because the artefact does; a crate that added one
//! would be sending a byte Winny never sends.
//!
//! The writer's buffer is 1024 bytes holding the tag plus a `strcpy` of the text, so
//! [`MAX_TEXT`] is 1022: the tag, the text, and the `strcpy`'s terminator, with nothing
//! over.

use crate::WinnyError;

/// The message's tag.
pub const TAG: u8 = 17;
/// The dispatcher's floor: `local_03 < 128` is the check, and `local_03` **includes the
/// tag**, so a message of 128 bytes or more is passed on and carries at least 127 bytes of
/// text.
pub const MIN_GUARD: usize = 128;
/// `char local_02[1024]` holds the tag and the text, and `strcpy` adds a terminator.
pub const MAX_TEXT: usize = 1022;

/// A text body.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Text {
    /// The text itself, without its terminator.
    pub body: Vec<u8>,
}

impl Text {
    /// The wire form the writer produces: the tag and the text, and **no terminator** —
    /// `mf_CMainControl_0370(local_01, local_02, strlen(arg_0) + 1)` copies the tag plus the
    /// text and leaves the `strcpy`'s NUL behind.
    ///
    /// Unchecked against [`MAX_TEXT`], because this is the byte-level shape; see
    /// [`Text::encode_checked`] for the writer's own limit.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.body.len() + 1);
        out.push(TAG);
        out.extend_from_slice(&self.body);
        out
    }

    /// The same, refusing a text longer than the writer's buffer can hold.
    pub fn encode_checked(&self) -> Result<Vec<u8>, WinnyError> {
        if self.body.len() > MAX_TEXT {
            return Err(WinnyError::TooLong {
                limit: MAX_TEXT,
                got: self.body.len(),
            });
        }
        Ok(self.encode())
    }

    /// Read one, enforcing the dispatcher's floor.
    ///
    /// The text is everything after the tag: the message carries no terminator, and the
    /// receiver's own `*(gbuf + local_03) = 0` supplies one after copying the body down.
    pub fn parse(bytes: &[u8]) -> Result<Self, WinnyError> {
        if bytes.is_empty() {
            return Err(WinnyError::Truncated { need: 1, got: 0 });
        }
        if bytes[0] != TAG {
            return Err(WinnyError::WrongTag {
                want: TAG,
                got: bytes[0],
            });
        }
        if bytes.len() < MIN_GUARD {
            return Err(WinnyError::BelowGuard {
                need: MIN_GUARD,
                got: bytes.len(),
            });
        }
        Ok(Text {
            body: bytes[1..].to_vec(),
        })
    }
}
