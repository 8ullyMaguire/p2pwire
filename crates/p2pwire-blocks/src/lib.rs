//! Piece and part arithmetic shared by the file-sharing protocols, extracted from two
//! implementations that already exist rather than designed in advance.
//!
//! This crate exists because eD2K and BitTorrent both answer the same two questions and
//! answer them *differently*, and the differences are the interesting part:
//!
//! | question | eD2K | BitTorrent |
//! |---|---|---|
//! | how many chunks | `size / 9_728_000 + 1`, **always**, even for an exact multiple | `ceil(size / piece_length)`, and **0** for an empty file |
//! | chunk limits | every chunk but the last is the same size; the last may be empty | every chunk but the last is `piece_length`; the last may be short, never empty |
//! | how a short chunk is represented | a real zero-length chunk that gets hashed | nothing — the last piece is simply shorter |
//!
//! So the shared type is the *description* of a chunking, and the two `plan` functions live
//! next to it with their own rules and their own tests. What was genuinely duplicated was
//! the boundary arithmetic and the byte-range of chunk *n*, and that is what
//! [`Chunking`] owns.
//!
//! Both source crates keep their own hashing: eD2K's MD4-per-part plus MD4-of-the-hashes,
//! and BitTorrent's SHA-1 per piece. Moving the hashes here would have been a forced
//! extraction — the digests differ, and so does the assembly rule.

/// A chunking of a file: a total size and a fixed chunk size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chunking {
    /// The file's total length in bytes.
    pub size: u64,
    /// The nominal chunk size. All chunks but the last are this long (or one longer, in
    /// eD2K's case, where a final empty chunk is possible and signalled by `empty_tail`).
    pub chunk_size: u64,
    /// How the chunk count is derived.
    pub rule: CountRule,
}

/// How a protocol counts its chunks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CountRule {
    /// `size / chunk_size + 1`, always. An exactly-divisible file gets a final **empty**
    /// chunk, and an empty file gets one empty chunk. This is eD2K.
    AlwaysPlusOne,
    /// `ceil(size / chunk_size)`, with an empty file having **zero** chunks. This is
    /// BitTorrent: an empty torrent has no pieces, not one empty piece.
    Ceil,
}

impl Chunking {
    /// eD2K's chunking: 9,728,000-byte parts, always one more than the division.
    pub fn ed2k(size: u64) -> Chunking {
        Chunking {
            size,
            chunk_size: 9_728_000,
            rule: CountRule::AlwaysPlusOne,
        }
    }

    /// BitTorrent's chunking. A piece length of 0 is refused by [`Chunking::count`].
    pub fn bittorrent(size: u64, piece_length: u64) -> Chunking {
        Chunking {
            size,
            chunk_size: piece_length,
            rule: CountRule::Ceil,
        }
    }

    /// The number of chunks.
    ///
    /// The `+ 1` rule is not a rounding convenience: eD2K's `GapList` does
    /// `m_iPartCount = fileSize / PARTSIZE + 1` unconditionally, and a one-part file's
    /// *file* hash is that single part's hash rather than a hash of hashes. Both facts fall
    /// out of the same expression, which is why it is one function and not two.
    pub fn count(&self) -> u64 {
        match self.rule {
            CountRule::AlwaysPlusOne => self.size / self.chunk_size + 1,
            CountRule::Ceil => {
                if self.size == 0 {
                    0
                } else {
                    self.size.div_ceil(self.chunk_size)
                }
            }
        }
    }

    /// Whether the last chunk is zero-length.
    ///
    /// True for an eD2K file whose size is an exact multiple of the part size (including a
    /// zero-length file). Never true for BitTorrent, where an empty file has no pieces.
    pub fn has_empty_tail(&self) -> bool {
        self.rule == CountRule::AlwaysPlusOne && self.size % self.chunk_size == 0
    }

    /// The byte range of chunk `index`, as `(start, len)`, or `None` if out of range.
    ///
    /// The range is half-open and its length is what a hasher must consume: a short last
    /// chunk yields its real length, and eD2K's empty tail yields `(size, 0)`.
    pub fn range(&self, index: u64) -> Option<(u64, u64)> {
        if index >= self.count() {
            return None;
        }
        let start = index * self.chunk_size;
        // `saturating_sub` matters for the AlwaysPlusOne rule: the empty tail's start is
        // exactly `size`, so the length is 0 rather than an underflow.
        let len = self.size.saturating_sub(start).min(self.chunk_size);
        Some((start, len))
    }

    /// Every chunk's range, in order. For a large file this is `count()` entries, so callers
    /// that only need one chunk should use [`Chunking::range`].
    pub fn ranges(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        (0..self.count()).filter_map(move |i| self.range(i))
    }

    /// The expected chunk length for `index`, which is `chunk_size` for every chunk but the
    /// last and the remainder for the last.
    pub fn expected_len(&self, index: u64) -> Option<u64> {
        self.range(index).map(|(_, len)| len)
    }
}
