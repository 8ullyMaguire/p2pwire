//! The eD2K file hash.
//!
//! An eD2K file hash is **not** a plain hash of the file, but it is not a
//! two-level hash of everything either — the rule has two halves and both are
//! easy to get wrong in different directions:
//!
//! ```text
//! parts     = size / 9_728_000 + 1          (always +1, even at an exact multiple)
//! part_hash = MD4(part)                     the last part may be short, or empty
//! file_hash = MD4(part_hash_0 ‖ … ‖ part_hash_{n-1})
//!             … except when there is only ONE part, where the file hash is that
//!               part's hash itself
//! ```
//!
//! So:
//!
//! | size        | parts              | file hash                       |
//! |-------------|--------------------|---------------------------------|
//! | 0           | one, empty         | `MD4("")`                       |
//! | 16          | one                | `MD4(file)`                     |
//! | 9 728 000   | full **+ empty**   | `MD4(MD4(full) ‖ MD4(""))`      |
//! | 9 728 001   | full + 1 byte      | `MD4(MD4(full) ‖ MD4(1 byte))`  |
//! | 19 456 000  | 2 full + empty     | `MD4(MD4(f) ‖ MD4(f) ‖ MD4(""))`|
//!
//! The `+ 1` and the one-part exception are both measured, not inferred: every
//! value in the table above is reproduced byte-for-byte by `rhash -E`, and the
//! `+ 1` is aMule's own `m_iPartCount = fileSize / PARTSIZE + 1` in
//! `src/GapList.cpp`. `tests/against_rhash.rs` pins all six vectors.
//!
//! **Consequence for callers:** for a file smaller than one part, the eD2K hash
//! *is* `MD4(file)` and there is nothing to be clever about. The mistake to avoid
//! is the opposite one — assuming a second hashing pass always happens.

use md4::Digest;

/// The eD2K part size: 9,728,000 bytes (9500 KiB).
pub const PART_SIZE: usize = 9_728_000;

/// The part size, as the shared chunker sees it.
///
/// This is deliberately the same number as [`PART_SIZE`] and a test asserts they agree: the
/// chunk arithmetic now lives in `p2pwire-blocks`, and a divergence between the two
/// constants would produce part hashes that no peer agrees with.
pub const PART_SIZE_U64: u64 = PART_SIZE as u64;

/// The eD2K hash of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileHash(pub [u8; 16]);

/// The per-part hashes of one file, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartHashes(pub Vec<[u8; 16]>);

impl PartHashes {
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    /// The part hash for part `index`, if the file has that part.
    pub fn get(&self, index: usize) -> Option<&[u8; 16]> {
        self.0.get(index)
    }
}

/// The number of parts a file of `size` bytes has.
///
/// Always `size / PART_SIZE + 1`: a file of exactly one part has **two** part
/// hashes, the second of the empty tail. An empty file has one empty part.
pub fn part_count(size: u64) -> u64 {
    // Delegated, not duplicated: `p2pwire-blocks` owns the `+ 1` rule and pins it against
    // this crate's own vectors in `tests/agrees_with_its_sources.rs`.
    p2pwire_blocks::Chunking::ed2k(size).count()
}

/// One part's MD4.
fn md4(bytes: &[u8]) -> [u8; 16] {
    let mut h = md4::Md4::new();
    h.update(bytes);
    let out = h.finalize();
    let mut a = [0u8; 16];
    a.copy_from_slice(&out);
    a
}

/// `MD4(part_hash_0 ‖ …)`, or the single part hash when there is only one.
///
/// Takes a non-empty slice: [`hash_file`] always produces at least one part, so
/// there is no empty case to handle and no unreachable arm to leave untested.
fn assemble(parts: &[[u8; 16]]) -> FileHash {
    match parts {
        // one part: the file hash IS that part's hash
        [one] => FileHash(*one),
        // two or more: MD4 over the concatenated part hashes
        [first, rest @ ..] => {
            let mut h = md4::Md4::new();
            h.update(first);
            for p in rest {
                h.update(p);
            }
            let out = h.finalize();
            let mut a = [0u8; 16];
            a.copy_from_slice(&out);
            FileHash(a)
        }
        [] => unreachable!("hash_file always yields at least one part"),
    }
}

/// Compute both the part hashes and the file hash of `data`.
pub fn hash_file(data: &[u8]) -> (FileHash, PartHashes) {
    // The chunk boundaries come from the shared chunker, so the empty tail is decided in one
    // place rather than by an `% == 0` check here and a `+ 1` there.
    let chunking = p2pwire_blocks::Chunking::ed2k(data.len() as u64);
    let mut parts: Vec<[u8; 16]> = Vec::with_capacity(chunking.count() as usize);
    for (start, len) in chunking.ranges() {
        let start = start as usize;
        let end = start + len as usize;
        parts.push(md4(&data[start..end]));
    }
    let file = assemble(&parts);
    (file, PartHashes(parts))
}

/// The file hash of a whole file — the value an `ed2k://` link carries.
pub fn file_hash(data: &[u8]) -> FileHash {
    hash_file(data).0
}

impl FileHash {
    /// The 16-byte hash as lower-case hex, the form an `ed2k://` link uses.
    pub fn to_hex(self) -> String {
        hex::encode(self.0)
    }

    /// Parse a 32-character hex hash, either case.
    pub fn from_hex(s: &str) -> Option<FileHash> {
        if s.len() != 32 {
            return None;
        }
        let v = hex::decode(s).ok()?;
        let mut a = [0u8; 16];
        a.copy_from_slice(&v);
        Some(FileHash(a))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// MD4 over a sequence of part hashes — the construction the tests compare
    /// [`hash_file`]'s output against. Test-only: production code path is
    /// [`assemble`], which streams rather than building an intermediate.
    fn md4_of_parts(parts: &[[u8; 16]]) -> [u8; 16] {
        let mut h = md4::Md4::new();
        for p in parts {
            h.update(p);
        }
        let out = h.finalize();
        let mut a = [0u8; 16];
        a.copy_from_slice(&out);
        a
    }

    /// byte i = (i * 7) mod 251, the pattern `tests/against_rhash.rs` uses.
    fn pattern(n: usize) -> Vec<u8> {
        (0..n).map(|i| ((i * 7) % 251) as u8).collect()
    }

    #[test]
    fn the_part_size_is_the_documented_one() {
        assert_eq!(PART_SIZE, 9_728_000);
        assert_eq!(PART_SIZE, 9500 * 1024);
    }

    #[test]
    fn the_part_count_is_always_size_over_part_size_plus_one() {
        // aMule, src/GapList.cpp: m_iPartCount = fileSize / PARTSIZE + 1
        assert_eq!(part_count(0), 1, "an empty file has one empty part");
        assert_eq!(part_count(1), 1);
        assert_eq!(part_count(PART_SIZE as u64 - 1), 1);
        assert_eq!(part_count(PART_SIZE as u64), 2, "exact multiple gets an empty tail part");
        assert_eq!(part_count(PART_SIZE as u64 + 1), 2);
        assert_eq!(part_count(2 * PART_SIZE as u64), 3);
        assert_eq!(part_count(2 * PART_SIZE as u64 + 1), 3);
    }

    #[test]
    fn a_file_under_one_part_hashes_once_not_twice() {
        // This is the one-part exception: the file hash IS the part hash.
        let data = b"ed2k test vector";
        let (file, parts) = hash_file(data);
        assert_eq!(parts.len(), 1);
        assert_eq!(file.0, md4(data), "one-part file: MD4(file)");
        assert_eq!(file.0, parts.0[0], "and it equals the only part hash");
    }

    #[test]
    fn the_part_hashes_are_one_more_than_the_chunks_at_an_exact_multiple() {
        let data = pattern(PART_SIZE);
        let (_, parts) = hash_file(&data);
        assert_eq!(parts.len(), 2, "full part plus the empty tail");
        assert_eq!(parts.0[0], md4(&data));
        assert_eq!(parts.0[1], md4(b""), "the trailing part is the hash of nothing");
    }

    #[test]
    fn a_two_part_file_hash_is_md4_of_the_part_hashes_in_order() {
        let data = pattern(PART_SIZE + 100);
        let (file, parts) = hash_file(&data);
        assert_eq!(parts.len(), 2);
        assert_eq!(file.0, md4_of_parts(&parts.0));
        // order matters
        let swapped = md4_of_parts(&[parts.0[1], parts.0[0]]);
        assert_ne!(file.0, swapped, "part order must change the file hash");
    }

    #[test]
    fn an_empty_file_is_one_empty_part_and_hashes_to_md4_of_nothing() {
        let (file, parts) = hash_file(b"");
        assert_eq!(parts.len(), 1);
        assert_eq!(file.0, md4(b""));
        assert_eq!(file.to_hex(), "31d6cfe0d16ae931b73c59d7e0c089c0");
    }

    #[test]
    fn a_part_hash_does_not_depend_on_what_follows_it() {
        let one = pattern(PART_SIZE);
        let longer = pattern(PART_SIZE + 5000);
        let (_, a) = hash_file(&one);
        let (_, b) = hash_file(&longer);
        assert_eq!(a.0[0], b.0[0]);
    }

    #[test]
    fn a_hash_round_trips_through_hex() {
        let h = file_hash(b"something");
        let s = h.to_hex();
        assert_eq!(s.len(), 32);
        assert_eq!(FileHash::from_hex(&s), Some(h));
        assert_eq!(FileHash::from_hex(&s.to_uppercase()), Some(h));
        assert_eq!(FileHash::from_hex("zz"), None);
        assert_eq!(FileHash::from_hex("00"), None, "16 bytes exactly");
    }
}
