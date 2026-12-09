//! §10.7's **Checks** table, rows Content, Size and Keyword — the checks that need a parsed
//! body rather than just the signature.
//!
//! ```text
//! Content   file for KEYWORD, note for NOTE, and no other of Record fields 1-3
//! Size      file.name 1..255 B; file.root 32 B; file.ed2k empty or 16 B;
//!           file.artist/album/title <= 128 B each; file.codec <= 32;
//!           note.rating 0..5; note.text <= 512 B; note.nick <= 64 B
//! Keyword   one keyword of file.name (§10.1) gives the request's target at its level
//! ```
//!
//! Every failure here is `REJECTED` on a storing node and a silent drop for a searcher
//! (§10.7), which is why the error type names the failing rule rather than a status.

use crate::frame::read_varint;
use crate::kad::keyword_targets_at;
use crate::kadmsg::Kind;
use crate::messages::{skip, take_len, HelloError};
use crate::peer::FileInfo;
use crate::record::Record;

/// §10.7's per-field caps. The reference table (line "Source record and `FileRequest`: …")
/// repeats them: note text 512 B, note nick 64 B, artist/album/title 128 B, codec 32 B.
pub const MAX_NOTE_TEXT: usize = 512;
/// See [`MAX_NOTE_TEXT`].
pub const MAX_NOTE_NICK: usize = 64;
/// See [`MAX_NOTE_TEXT`].
pub const MAX_TAG: usize = 128;
/// See [`MAX_NOTE_TEXT`].
pub const MAX_CODEC_TAG: usize = 32;
/// `note.rating`'s range: 0 = none, 1..=5 the scale (§10.3).
pub const MAX_RATING: u32 = 5;

/// §10.3's `Note`: an uploader's rating and comment on a file.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Note {
    /// 1..5, 0 = none.
    pub rating: u32,
    /// At most [`MAX_NOTE_TEXT`] bytes of UTF-8.
    pub text: String,
    /// "publisher's name as it wants it shown"; optional, at most [`MAX_NOTE_NICK`] bytes.
    pub nick: String,
}

impl Note {
    /// Parse a `Note`, enforcing the text and nick caps and the rating range.
    pub fn decode(buf: &[u8]) -> Result<Note, HelloError> {
        let mut n = Note::default();
        let mut at = 0usize;
        while at < buf.len() {
            let (key, k) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
            at += k;
            let field = key >> 3;
            let wire = key & 7;
            match (field, wire) {
                (1, 0) => {
                    let (v, k) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
                    at += k;
                    n.rating = v as u32;
                }
                (2, 2) | (3, 2) => {
                    let (b, k) = take_len(buf, at)?;
                    at += k;
                    let s = core::str::from_utf8(b)
                        .map_err(|_| HelloError::Malformed)?
                        .to_owned();
                    if field == 2 {
                        n.text = s;
                    } else {
                        n.nick = s;
                    }
                }
                _ => at += skip(buf, at, wire)?,
            }
        }
        if n.rating > MAX_RATING {
            return Err(HelloError::Malformed);
        }
        if n.text.len() > MAX_NOTE_TEXT {
            return Err(HelloError::Malformed);
        }
        if n.nick.len() > MAX_NOTE_NICK {
            return Err(HelloError::Malformed);
        }
        Ok(n)
    }

    /// Serialise a `Note`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.rating != 0 {
            put_varint(1, u64::from(self.rating), &mut out);
        }
        if !self.text.is_empty() {
            put_bytes(2, self.text.as_bytes(), &mut out);
        }
        if !self.nick.is_empty() {
            put_bytes(3, self.nick.as_bytes(), &mut out);
        }
        out
    }
}

/// Which §10.7 check a record failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckError {
    /// Content: the kind's field is missing, or another of `Record` fields 2–3 is present.
    Content {
        kind: Kind,
        has_file: bool,
        has_note: bool,
    },
    /// `file.name` is empty or over 255 bytes (§10.7, §5.4).
    NameLen(usize),
    /// `file.root` is not 32 bytes (§7: a root is 32 bytes).
    RootLen(usize),
    /// `file.ed2k` is neither empty nor 16 bytes (§10.7, §7.4).
    Ed2kLen(usize),
    /// A media tag is over its cap.
    TagLen {
        field: &'static str,
        len: usize,
        max: usize,
    },
    /// `note.rating` is above 5.
    Rating(u32),
    /// `file` or `note` is not well-formed protobuf.
    BodyMalformed,
    /// Keyword: no keyword of `file.name` gives the request's target at its `level`.
    NotAKeywordOf,
}

/// §10.7's Content, Size and Keyword rows for a parsed `Record`.
///
/// `request_target` and `level` are the request's own (§10.3's `target` and `level`); the
/// Keyword row is "one keyword of `file.name` (§10.1) gives the request's target at its
/// `level`", so the record's author must have published it under a keyword it actually
/// contains.
pub fn check_record(
    kind: Kind,
    record: &Record,
    request_target: &[u8; 16],
    level: u8,
) -> Result<(), CheckError> {
    // Content row.
    let (needs_file, needs_note) = match kind {
        Kind::Keyword => (true, false),
        Kind::Note => (false, true),
        // Other kinds have their own documents; this table's Content row is about 1-3.
        _ => (false, false),
    };
    if needs_file && record.file.is_none() {
        return Err(CheckError::Content {
            kind,
            has_file: false,
            has_note: record.note.is_some(),
        });
    }
    if needs_note && record.note.is_none() {
        return Err(CheckError::Content {
            kind,
            has_file: record.file.is_some(),
            has_note: false,
        });
    }
    // "and no other of `Record` fields 1–3": a KEYWORD must not carry a note and vice versa.
    if needs_file && record.note.is_some() {
        return Err(CheckError::Content {
            kind,
            has_file: true,
            has_note: true,
        });
    }
    if needs_note && record.file.is_some() {
        return Err(CheckError::Content {
            kind,
            has_file: true,
            has_note: true,
        });
    }

    // Size row.
    let mut file = None;
    if let Some(body) = &record.file {
        // Lenient parse, then the size row: §10.7 makes each cap its own check, so the
        // error must name which one failed rather than "the body was refused".
        let f = FileInfo::decode_lenient(body).map_err(|_| CheckError::BodyMalformed)?;
        check_file_sizes(&f)?;
        file = Some(f);
    }
    if let Some(body) = &record.note {
        // The note's own caps are its Size-row entries; a parse failure is its own fault.
        Note::decode(body).map_err(|_| CheckError::BodyMalformed)?;
    }

    // Keyword row: only a KEYWORD record carries a name whose keywords must include the
    // request's target.
    if kind == Kind::Keyword {
        if let Some(f) = &file {
            if !keyword_targets_at(&f.name, level)
                .iter()
                .any(|t| t == request_target)
            {
                return Err(CheckError::NotAKeywordOf);
            }
        }
    }

    Ok(())
}

/// §10.7's Size row for `FileInfo`.
pub fn check_file_sizes(f: &FileInfo) -> Result<(), CheckError> {
    let name = f.name.len();
    if name == 0 || name > 255 {
        return Err(CheckError::NameLen(name));
    }
    if f.root.len() != 32 {
        return Err(CheckError::RootLen(f.root.len()));
    }
    if !f.ed2k.is_empty() && f.ed2k.len() != 16 {
        return Err(CheckError::Ed2kLen(f.ed2k.len()));
    }
    for (field, s, max) in [
        ("artist", &f.artist, MAX_TAG),
        ("album", &f.album, MAX_TAG),
        ("title", &f.title, MAX_TAG),
        ("codec", &f.codec, MAX_CODEC_TAG),
    ] {
        if s.len() > max {
            return Err(CheckError::TagLen {
                field,
                len: s.len(),
                max,
            });
        }
    }
    Ok(())
}

/// The smallest name §10.7 and §10.1 allow: one code point, which is at least
/// [`crate::kad::KEYWORD_MIN_BYTES`] bytes for the script it is written in.
pub const MIN_NAME_BYTES: usize = 1;

fn put_varint(field: u64, value: u64, out: &mut Vec<u8>) {
    crate::messages::put_key((field << 3) | 0, out);
    crate::messages::put_raw(value, out);
}

fn put_bytes(field: u64, value: &[u8], out: &mut Vec<u8>) {
    crate::messages::put_key((field << 3) | 2, out);
    crate::messages::put_raw(value.len() as u64, out);
    out.extend_from_slice(value);
}
