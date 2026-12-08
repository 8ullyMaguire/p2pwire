//! Tag 21 — a data block an uploader sends, and the block cache's on-disk form.
//!
//! ```text
//! /* the writer, `71/CMainControl.cpp:5394` */
//! gbuf20000_hatena3[0] = 21;
//! local_12 = ((struct_wk_0780 *)gbuf20000_hatena3)->data;
//! *((int *)local_12)       = local_00->m_int_unk20;                 // body 0  work id
//! *((int *)(local_12 + 4)) = local_11;                              // body 4  block index
//! local_13 = fread(local_12 + 24, 1, 0x10000, local_07);            // body 24 payload
//! MD5calc(local_12 + 24, (unsigned char *)(local_12 + 8), local_13); // digest → body 8
//! m_CRC4.setupkey(local_15); m_CRC4.crypter(local_12 + 24, local_13);
//! local_10 = local_13 + 16;
//! mf_CMainControl_0370(local_03, gbuf20000_hatena3, local_10 + 9);
//!
//! /* the dispatcher, `:4227` */
//! if (! (local_04!=21||local_03<9) ) {
//!     local_23 = ((struct_wk_0780 *)gbuf_recvbuf)->data;
//!     this->mf_CMainControl_0920(arg_0, *((int *)local_23), *((int *)(local_23+4)),
//!                                local_23 + 8, (unsigned int)local_03 - 9);
//! }
//! ```
//!
//! The body is `[work u32][block u32][digest 16][payload]`. The writer's tail is
//! `local_10 = payload + 16` — the digest counts **inside** the tail — and the wire length is
//! `local_10 + 9`, so a payload of `n` bytes is `n + 25` on the wire.
//!
//! ## The digest covers the plaintext, the wire carries the ciphertext
//!
//! `MD5calc` runs **before** `crypter` in the writer; the receiver (`:5547`) reverses it —
//! `crypter` then `MD5calc` then `memcmp`. Digesting the ciphertext instead would round-trip
//! perfectly inside one crate and never interoperate, so [`UploadBlock::digest_covers_plaintext`]
//! states the order as data.
//!
//! ## The block cache
//!
//! The receiver writes the tail **verbatim** to disk — `fwrite(arg_3, arg_4, 1, local_04)` —
//! so a cache entry is `[digest 16][ciphertext]` at offset `block * 0x10010 + 320` past the
//! key file's own header. That is [`MAX_CACHED_BLOCK`], and the uploader's cache path reads
//! exactly that shape back (`:5418`: `fread(local_12 + 8, 1, 0x10010)`, decrypt at `+16`,
//! digest, compare against the stored sixteen). The two sites agree, which is why the constant
//! is evidenced rather than inferred.
//!
//! ## The guard and the handler disagree by sixteen bytes
//!
//! The guard is `local_03 < 9` — a nine-byte message, eight-byte body, **no tail at all**.
//! The handler then evaluates `arg_4 - 16` on that tail and passes the result to
//! `m_CRC4.crypter` and `MD5calc` as a length. For a tail under sixteen bytes that is a
//! **negative** length, after a `memcpy` of `arg_4` bytes and a sixteen-byte `memcmp` over a
//! buffer only `arg_4` bytes long. [`cipher_len`] is that arithmetic made executable so the
//! claim is measured rather than asserted.
//!
//! No writer can produce such a message: the send gate is `if (local_10 > 16)`, and
//! [`WRITER_GATE`] is that number. So the crate reproduces the writer's gate — it refuses a
//! zero-byte payload — and refuses to parse a tail shorter than a digest, which the artefact's
//! dispatcher does not.

use crate::WinnyError;

/// The message's tag.
pub const TAG: u8 = 21;
/// Two words: the work id and the block index.
pub const HEADER_LEN: usize = 8;
/// The MD5 digest's length, and the shortest tail the handler can actually use.
pub const DIGEST_LEN: usize = 16;
/// The dispatcher's floor: `local_03 < 9`, which counts the tag — an eight-byte body.
pub const MIN_GUARD: usize = 9;
/// The shortest tail the handler can compute on: the digest, with no payload.
pub const MIN_TAIL: usize = DIGEST_LEN;
/// The writer's gate: `if (local_10 > 16)`, where `local_10` is the tail.
pub const WRITER_GATE: usize = 16;
/// `fread(local_12 + 24, 1, 0x10000, local_07)` — the payload cap.
pub const MAX_BLOCK: usize = 0x1_0000;
/// `fread(local_12 + 8, 1, 0x10010)` — the cached form: digest and payload together.
pub const MAX_CACHED_BLOCK: usize = MAX_BLOCK + DIGEST_LEN;

/// A data block, as it travels on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadBlock {
    /// Body 0 — `m_int_unk20`, matched at the receiver against the download work item's
    /// `Get_int_unk32()`.
    pub work: u32,
    /// Body 4 — `m_int_unk31`, the index of the 64 KiB block.
    pub block: u32,
    /// Body 8 — the MD5 of the **plaintext** payload.
    pub digest: [u8; DIGEST_LEN],
    /// Body 24 — the payload, already RC4'd under a key derived from the block index when it
    /// travels.
    pub payload: Vec<u8>,
}

impl UploadBlock {
    /// The message, refusing what the writer's own gates refuse.
    pub fn encode(&self) -> Result<Vec<u8>, WinnyError> {
        if self.payload.len() > MAX_BLOCK {
            return Err(WinnyError::TooLong {
                limit: MAX_BLOCK,
                got: self.payload.len(),
            });
        }
        // `local_10 > 16` with `local_10 = payload + 16`, written as the writer writes it
        // rather than as `len() <= 0`, which clippy rightly reads as always-true.
        if self.payload.len() + DIGEST_LEN <= WRITER_GATE {
            // `local_10 > 16` with local_10 = payload + 16.
            return Err(WinnyError::EmptyBlock {
                got: self.payload.len(),
            });
        }
        let mut out = Vec::with_capacity(self.wire_len());
        out.push(TAG);
        out.extend_from_slice(&self.work.to_le_bytes());
        out.extend_from_slice(&self.block.to_le_bytes());
        out.extend_from_slice(&self.digest);
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// `local_10 + 9` with `local_10 = payload + 16`: the payload plus twenty-five.
    pub fn wire_len(&self) -> usize {
        self.payload.len() + HEADER_LEN + DIGEST_LEN + 1
    }

    /// The tail the dispatcher hands the handler: `local_03 - 9`.
    pub fn tail_len(&self) -> usize {
        DIGEST_LEN + self.payload.len()
    }

    /// The order the artefact computes in: digest of the plaintext, then encrypt; decrypt,
    /// then digest, then compare. Stated as data so a reader cannot invert it silently.
    pub const fn digest_covers_plaintext() -> bool {
        true
    }

    /// Read one, requiring a tail at least a digest long.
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
        // Only the tag and the two header words are structural; the digest is part of the
        // tail, and a tail shorter than a digest gets its own error so the two facts stay
        // distinguishable — the dispatcher's guard covers the header and not the digest.
        let need = 1 + HEADER_LEN;
        if bytes.len() < need {
            return Err(WinnyError::Truncated {
                need,
                got: bytes.len(),
            });
        }
        let tail = bytes.len() - 1 - HEADER_LEN;
        if tail < MIN_TAIL {
            return Err(WinnyError::ShortTail {
                need: MIN_TAIL,
                got: tail,
            });
        }
        Ok(UploadBlock {
            work: u32::from_le_bytes(bytes[1..5].try_into().unwrap()),
            block: u32::from_le_bytes(bytes[5..9].try_into().unwrap()),
            digest: bytes[9..25].try_into().unwrap(),
            payload: bytes[25..].to_vec(),
        })
    }
}

/// The handler's own arithmetic on the tail: `arg_4 - 16`, in a signed int. Negative for any
/// tail the dispatcher's guard admits below sixteen bytes.
pub fn cipher_len(tail: usize) -> i64 {
    tail as i64 - DIGEST_LEN as i64
}
