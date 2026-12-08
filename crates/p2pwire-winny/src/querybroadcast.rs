//! Tags 12 and 15 — a query broadcast: two strings and a word, 277 bytes.
//!
//! ```text
//! /* mf_CMainControl_0870, `71/CMainControl.cpp:4796` */
//! local_00 = local_02 + 1;
//! local_02[0] = 12;
//! strcpy(local_00, arg_0);                  // body 0   .. up to 255 + NUL
//! strcpy(local_00+256, arg_1);              // body 256 .. up to 511 + NUL
//! *((int *)(local_00+272)) = m_int_unk41;   // body 272 .. 275
//! mf_CMainControl_0370(local_01, local_02, 277);
//! ```
//!
//! The writer promises 256 bytes per name and then puts a word at body 272, so the second
//! name's field is **sixteen bytes** before the word begins — the `strcpy` can write past
//! it, and does, and the word is written over the result. The receiver reads the second
//! field as a C string from body 256 (`local_21+256`) with no terminator of its own; when
//! the name fills its sixteen bytes there is nothing to stop it running into the word's
//! bytes. [`QueryBroadcast::encode`] therefore refuses a second name longer than fifteen
//! bytes and [`parse`] refuses a field without a terminator, because a name that cannot be
//! delimited is not a name the receiver can read.
//!
//! Neither branch of the dispatcher (`:4198`, `:4204`) checks `local_03` at all — the only
//! two bodies in it that do not — so a short message is read to body 272 regardless.
//! [`MIN_GUARD`] is `0` because that is what the source does.
//!
//! Tag 15 is the same body with the same field offsets; only the boolean passed to the
//! handler differs (`false` for 12, `true` for 15), and the handler reads it as "this came
//! from the BBS port".

use crate::WinnyError;

/// The query, from the ordinary port.
pub const TAG_QUERY: u8 = 12;
/// The query, from the BBS port: same bytes, `true` at the handler.
pub const TAG_QUERY_BBS: u8 = 15;
/// The first name's stride, and the offset of the second name.
pub const NAME_FIELD: usize = 256;
/// Body: two 256-byte name fields' worth of striding, but the word at 272 cuts the second
/// to sixteen usable bytes.
pub const BODY_LEN: usize = 276;
/// The message: the tag and the body.
pub const WIRE_LEN: usize = BODY_LEN + 1;
/// What the dispatcher checks: nothing.
pub const MIN_GUARD: usize = 0;
/// The most a second name may carry and still be delimited: body 257..272.
pub const MAX_SECOND_NAME: usize = 15;

/// A query broadcast.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QueryBroadcast {
    /// The first name, up to 255 bytes plus its terminator inside body 0..256.
    pub name: Vec<u8>,
    /// The second name, up to **15** bytes; see [`MAX_SECOND_NAME`].
    pub name2: Vec<u8>,
    /// `m_int_unk41`, written at body 272.
    pub word: u32,
}

impl QueryBroadcast {
    /// The 277 bytes for `tag`.
    ///
    /// The result is always [`WIRE_LEN`] bytes because the artefact's is. A name that
    /// cannot be delimited is refused rather than truncated: the first over 255 bytes
    /// (255 plus a terminator fills body 0..256) and the second over [`MAX_SECOND_NAME`]
    /// (fifteen plus a terminator fills body 256..272, where the word begins).
    pub fn encode(&self, tag: u8) -> Result<Vec<u8>, WinnyError> {
        if self.name.len() >= NAME_FIELD {
            return Err(WinnyError::UnterminatedName { field: self.name.len() });
        }
        if self.name2.len() > MAX_SECOND_NAME {
            return Err(WinnyError::UnterminatedName { field: self.name2.len() });
        }
        let mut out = vec![0u8; WIRE_LEN];
        out[0] = tag;
        out[1..1 + self.name.len()].copy_from_slice(&self.name);
        out[1 + NAME_FIELD..1 + NAME_FIELD + self.name2.len()].copy_from_slice(&self.name2);
        out[1 + 272..1 + 276].copy_from_slice(&self.word.to_le_bytes());
        Ok(out)
    }

    /// Read one, requiring the full 277 bytes and both names terminated inside their
    /// fields.
    pub fn parse(bytes: &[u8]) -> Result<Self, WinnyError> {
        if bytes.len() < WIRE_LEN {
            return Err(WinnyError::Truncated {
                need: WIRE_LEN,
                got: bytes.len(),
            });
        }
        if bytes[0] != TAG_QUERY && bytes[0] != TAG_QUERY_BBS {
            return Err(WinnyError::WrongTag {
                want: TAG_QUERY,
                got: bytes[0],
            });
        }
        let name = cstr(&bytes[1..1 + NAME_FIELD])?;
        let name2 = cstr(&bytes[1 + NAME_FIELD..1 + 272])?;
        Ok(QueryBroadcast {
            name,
            name2,
            word: u32::from_le_bytes(bytes[273..277].try_into().unwrap()),
        })
    }

    /// The tag, when the buffer begins with one of the pair.
    pub fn tag(bytes: &[u8]) -> Option<u8> {
        bytes.first().copied().filter(|t| *t == TAG_QUERY || *t == TAG_QUERY_BBS)
    }
}

fn cstr(field: &[u8]) -> Result<Vec<u8>, WinnyError> {
    match field.iter().position(|&b| b == 0) {
        Some(end) => Ok(field[..end].to_vec()),
        None => Err(WinnyError::UnterminatedName { field: field.len() }),
    }
}
