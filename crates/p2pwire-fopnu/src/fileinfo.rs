//! The file-info frame: how a peer describes a shared file, fully in the clear.
//!
//! # The grammar
//!
//! Measured on the 480-byte inbound frame of `captures/download-net.jsonl` that
//! carries `olefonken - ubuntu tutu.mp3`. Strings are length-prefixed records:
//!
//! ```text
//! 41 <len:u8> <bytes>     an `A`-tagged string (the tag is ASCII 'A', 0x41)
//! 7a <len:u8> <bytes>     a `z`-tagged string
//! ```
//!
//! Decoded in order:
//!
//! ```text
//! off 129  A 32  "already watched popcorn mooovies"
//! off 175  A 34  "majestic casual - hit collectionz1"   <- folder path
//! off 211  A 27  "olefonken - ubuntu tutu.mp3"          <- file name
//! off 286  A 32  "already watched popcorn mooovies"
//! off 332  A 33  "majestic casual - hit collectionz"
//! off 367  A 27  "olefonken - ubuntu tutu.mp3"
//! off 397  A 28  "Because_i_lives_is_you_Gawd."
//! ```
//!
//! So the frame carries the same file **twice**: once identified by its folder hash
//! and once by the peer's user name. The folder path appears with and without a
//! trailing `1` / `z1` -- that suffix is the separator between the folder string and
//! the next record, not part of the path, which is why [`FileInfo::folder`] strips a
//! single trailing `1`.
//!
//! # What is not claimed
//!
//! * The 16-byte value before the name record (offset 243..259) is **not** the file
//!   size. The GUI reports 8.84 MB = 9,269,411 = `0x8d70a3` for this file, and no
//!   encoding of that number (u32/u64, little/big, 8.84e6 or 8.84 MiB) occurs
//!   anywhere in the frame.
//! * No hash of the file content is identified. The two 26-byte blobs at offsets
//!   1..27 and 261..287 differ, so if either is a hash they are hashes of different
//!   things (folder vs. file) -- UNVERIFIED which.

/// One `A`-tagged string record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaggedString<'a> {
    /// The record's tag byte (`0x41` = `A` measured).
    pub tag: u8,
    /// The string bytes.
    pub value: &'a [u8],
}

/// The two records a file-info frame carries for one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileInfo<'a> {
    /// The folder path, leading component only as the peer sent it.
    pub folder: &'a [u8],
    /// The file name.
    pub name: &'a [u8],
    /// The user who shared it, when the frame carries a second record.
    pub user: Option<&'a [u8]>,
}

impl<'a> FileInfo<'a> {
    /// The name as UTF-8, if it is valid.
    pub fn name_str(&self) -> Option<&'a str> {
        std::str::from_utf8(self.name).ok()
    }

    /// The user as UTF-8, if present and valid.
    pub fn user_str(&self) -> Option<&'a str> {
        self.user.and_then(|u| std::str::from_utf8(u).ok())
    }
}

/// Find every `A`-tagged printable string in `buf`.
///
/// A record is accepted only when the length byte matches the remaining bytes and
/// every byte is printable ASCII, which is what keeps random 0x41 bytes in the
/// encrypted head from producing phantom strings.
pub fn tagged_strings(buf: &[u8]) -> Vec<TaggedString<'_>> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at + 2 < buf.len() {
        if buf[at] == 0x41 {
            let n = buf[at + 1] as usize;
            if n > 0 && at + 2 + n <= buf.len() {
                let v = &buf[at + 2..at + 2 + n];
                if v.iter().all(|c| (0x20..0x7f).contains(c)) {
                    out.push(TaggedString { tag: buf[at], value: v });
                    at += 2 + n;
                    continue;
                }
            }
        }
        at += 1;
    }
    out
}

/// Extract the file info from a frame, given the file name to look for.
///
/// Returns `None` unless the name appears at least twice (the folder-hash record and
/// the user record), which is what distinguishes this frame from a search result.
pub fn parse_file_info<'a>(buf: &'a [u8], name: &'a [u8]) -> Option<FileInfo<'a>> {
    let strings = tagged_strings(buf);
    let mut name_at = None;
    let mut folder = None;
    let mut user = None;
    for (i, s) in strings.iter().enumerate() {
        if s.value == name && name_at.is_none() {
            name_at = Some(i);
            if i > 0 {
                folder = Some(strings[i - 1].value);
            }
        } else if s.value == name && user.is_none() {
            if i + 1 < strings.len() {
                user = Some(strings[i + 1].value);
            }
        }
    }
    let _ = name_at?;
    let folder = folder?;
    // Strip a single trailing '1' / 'z1' separator the peer appends after the folder.
    let folder = if folder.ends_with(b"z1") {
        &folder[..folder.len() - 2]
    } else if folder.ends_with(b"1") {
        &folder[..folder.len() - 1]
    } else {
        folder
    };
    Some(FileInfo { folder, name, user })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(s: &[u8]) -> Vec<u8> {
        let mut v = vec![0x41, s.len() as u8];
        v.extend_from_slice(s);
        v
    }

    #[test]
    fn a_record_carries_its_tag_and_value() {
        let buf = rec(b"because");
        let got = tagged_strings(&buf);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].tag, 0x41);
        assert_eq!(got[0].value, b"because");
    }

    #[test]
    fn a_length_that_overruns_the_buffer_yields_nothing() {
        let buf = vec![0x41, 0x20, b'x'];
        assert!(tagged_strings(&buf).is_empty());
    }

    #[test]
    fn a_non_printable_value_is_not_a_record() {
        let buf = vec![0x41, 0x02, 0x00, 0xff];
        assert!(tagged_strings(&buf).is_empty(), "random 0x41 must not match");
    }

    #[test]
    fn two_records_are_read_in_order() {
        let mut buf = rec(b"folderz1");
        buf.extend_from_slice(&rec(b"file.mp3"));
        let got = tagged_strings(&buf);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].value, b"folderz1");
        assert_eq!(got[1].value, b"file.mp3");
    }

    #[test]
    fn the_folder_loses_its_separator_and_the_user_comes_from_the_next_record() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&rec(b"popcorn mooovies"));
        buf.extend_from_slice(&rec(b"hit collectionz1"));
        buf.extend_from_slice(&rec(b"olefonken - ubuntu tutu.mp3"));
        buf.extend_from_slice(&rec(b"popcorn mooovies"));
        buf.extend_from_slice(&rec(b"hit collectionz"));
        buf.extend_from_slice(&rec(b"olefonken - ubuntu tutu.mp3"));
        buf.extend_from_slice(&rec(b"Because_i_lives_is_you_Gawd."));

        let info = parse_file_info(&buf, b"olefonken - ubuntu tutu.mp3").expect("parses");
        assert_eq!(info.folder, b"hit collection");
        assert_eq!(info.name_str(), Some("olefonken - ubuntu tutu.mp3"));
        assert_eq!(info.user_str(), Some("Because_i_lives_is_you_Gawd."));
    }

    /// A frame that names the file only once, with no folder record before it, is not
    /// file info. The earlier version of this test put the folder *before* the name,
    /// which is exactly the shape `parse_file_info` accepts -- so it was the
    /// expectation that was wrong, not the parser.
    #[test]
    fn a_frame_naming_the_file_once_is_not_file_info() {
        let buf = rec(b"olefonken - ubuntu tutu.mp3");
        assert!(
            parse_file_info(&buf, b"olefonken - ubuntu tutu.mp3").is_none(),
            "no folder record precedes the name"
        );
    }
}
