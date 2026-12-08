//! GNUnet's ECRS: the Encoding for Censorship-Resistant Sharing, at the block layer.
//!
//! A file is split into 32 KiB DBlocks. Each DBlock becomes a **CHK**: its plaintext is hashed
//! with SHA-512 to make an encryption key (`key`), encrypted with XChaCha20-Poly1305 under a key
//! and nonce derived from that hash, and the ciphertext is hashed with SHA-512 to make the
//! lookup id (`query`). Those query values are then packed into IBlocks, which are themselves
//! CHK-encoded, up to a single root. The root's query is the `gnunet://fs/chk/` identity of the
//! file.
//!
//! # The two hashes
//!
//! A CHK is a *pair*, and the distinction is easy to lose: `key` describes the plaintext and is
//! used to encrypt; `query` describes the ciphertext and is used to find the block. Swapping them
//! produces a block nobody can look up, and because both are 64-byte hashes the mistake is
//! invisible in any round-trip test.
//!
//! # The derivation is GNUnet's, not RFC 5869
//!
//! [`derive_aead`] extracts with **HMAC-SHA512** and expands with **HMAC-SHA256**. A textbook
//! HKDF uses one hash for both steps and would produce different keys for every block, so the
//! choice is pinned by the vectors rather than assumed.
//!
//! # The tree
//!
//! `CHK_PER_INODE` is 256 and `DBLOCK_SIZE` is 32 KiB, so a depth-1 tree covers exactly 8 MiB.
//! Depth is **always at least 1**: a file that fits in one DBlock has depth 1 and its root CHK is
//! that DBlock's CHK, with no separate root node. IBlock payloads are the children's **query**
//! values, 128 bytes each.
//!
//! # Not implemented
//!
//! The `gnunet://` URI encodings, KBlocks and SBlocks (keyword and namespace search), the DHT and
//! datastore layers, and the AEAD's associated data - GNUnet's encoder passes none.
//!
//! Sources: GNUnet's `src/service/fs/fs_tree.c`, `src/service/fs/fs_tree.h`,
//! `src/service/fs/fs_api.h` (`CHK_PER_INODE`), `src/service/fs/fs.h` (`DBLOCK_SIZE`,
//! `ContentHashKey`), `src/lib/util/crypto_hkdf.c`, `crypto_hash.c` and `crypto_symmetric.c`, read
//! from <https://git.gnunet.org/gnunet.git> and reproduced in the test oracle.

#![deny(missing_docs)]

use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha512};

type HmacSha512 = Hmac<Sha512>;
type HmacSha256 = Hmac<sha2::Sha256>;

/// `fs.h`: "DBLOCK_SIZE (32 * 1024)".
pub const DBLOCK_SIZE: usize = 32 * 1024;

/// `fs_api.h`: "CHK_PER_INODE 256".
pub const CHK_PER_INODE: u64 = 256;

/// A CHK is two 64-byte hashes, so one entry is 128 bytes.
pub const CHK_LEN: usize = 128;

/// The Poly1305 tag's length, which the ciphertext grows by.
pub const AEAD_TAG: usize = 16;

/// `crypto_hash.c`: `GNUNET_CRYPTO_hash` is `crypto_hash_sha512`.
pub const HASH_LEN: usize = 64;

// ---------------------------------------------------------------------------
// errors
// ---------------------------------------------------------------------------

/// Why a file could not be encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcreError {
    /// A zero-length file has no ECRS encoding; `calculate_block_size` asserts `fsize > 0`.
    EmptyFile,
    /// An offset was past the end of the file.
    OffsetPastEnd,
    /// The AEAD refused to encrypt, which means the key or nonce length was wrong.
    EncryptionFailed,
}

impl fmt::Display for EcreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EcreError::EmptyFile => f.write_str("ECRS has no encoding for a zero-length file"),
            EcreError::OffsetPastEnd => f.write_str("the offset is past the end of the file"),
            EcreError::EncryptionFailed => f.write_str("the AEAD refused to encrypt the block"),
        }
    }
}

impl std::error::Error for EcreError {}

// ---------------------------------------------------------------------------
// tree arithmetic, transcribed
// ---------------------------------------------------------------------------

/// `GNUNET_FS_compute_depth`: "always > 0. A depth of 1 means only a DBLOCK."
pub fn compute_depth(flen: u64) -> u32 {
    let mut depth = 1u32;
    let mut fl = DBLOCK_SIZE as u64;
    while fl < flen {
        depth += 1;
        match fl.checked_mul(CHK_PER_INODE) {
            Some(v) => fl = v,
            // fs_tree.c returns here on overflow "this is a HUGE file..."
            None => return depth,
        }
    }
    depth
}

/// `GNUNET_FS_tree_compute_tree_size`: the bytes a subtree of this depth covers at most.
pub fn tree_compute_tree_size(depth: u32) -> u64 {
    let mut rsize = DBLOCK_SIZE as u64;
    for _ in 0..depth {
        rsize = rsize.saturating_mul(CHK_PER_INODE);
    }
    rsize
}

/// `GNUNET_FS_tree_calculate_block_size`: how many **plaintext** bytes this node holds.
///
/// For an IBlock the result is `n * CHK_LEN`, rounded up at subtree granularity - which is why a
/// partial IBlock near the end of a file is not a power of two.
pub fn calculate_block_size(fsize: u64, offset: u64, depth: u32) -> usize {
    if offset >= fsize {
        return 0;
    }
    if depth == 0 {
        let ret = DBLOCK_SIZE as u64;
        if offset + ret > fsize {
            return (fsize - offset) as usize;
        }
        return ret as usize;
    }
    let rsize = tree_compute_tree_size(depth - 1);
    let mut epos = offset.saturating_add(rsize.saturating_mul(CHK_PER_INODE));
    if epos < offset || epos > fsize {
        epos = fsize;
    }
    let chks = (epos - offset).div_ceil(rsize);
    (chks * CHK_LEN as u64) as usize
}

// ---------------------------------------------------------------------------
// hashing and derivation
// ---------------------------------------------------------------------------

/// `GNUNET_CRYPTO_hash`: SHA-512, all 64 bytes kept.
pub fn hash(data: &[u8]) -> [u8; HASH_LEN] {
    let d = Sha512::digest(data);
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(&d);
    out
}

/// `hkdf_expand_fixed`: HMAC-SHA256 over (previous output, context, counter).
fn hkdf_expand_fixed(prk: &[u8], ctx: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut left = out_len;
    let mut counter = 1u8;
    loop {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(prk).expect("hmac accepts any key length");
        if !out.is_empty() {
            let prev = out[out.len() - 32.min(out.len())..].to_vec();
            mac.update(&prev);
        }
        mac.update(ctx);
        mac.update(&[counter]);
        let block = mac.finalize().into_bytes();
        let take = left.min(32);
        out.extend_from_slice(&block[..take]);
        left -= take;
        if left == 0 {
            return out;
        }
        counter = counter.wrapping_add(1);
    }
}

/// `GNUNET_CRYPTO_hkdf_gnunet_v`: extract with HMAC-SHA512, expand with HMAC-SHA256.
///
/// The two different hash functions are GNUnet's own choice; a one-hash HKDF gives different
/// bytes for every block.
fn hkdf_gnunet(label: &str, skm: &[u8], out_len: usize) -> Vec<u8> {
    let mut mac = <HmacSha512 as Mac>::new_from_slice(label.as_bytes())
        .expect("hmac accepts any key length");
    mac.update(skm);
    let prk = mac.finalize().into_bytes();
    hkdf_expand_fixed(&prk, label.as_bytes(), out_len)
}

/// `GNUNET_FS_hash_to_symmetric_key`: derive the AEAD key and nonce from a CHK's `key`.
pub fn derive_aead(key_hash: &[u8; HASH_LEN]) -> ([u8; 32], [u8; 24]) {
    let sk = hkdf_gnunet("Hash key derivation", key_hash, 32);
    let nonce = hkdf_gnunet("Initialization vector derivation", key_hash, 24);
    let mut k = [0u8; 32];
    let mut n = [0u8; 24];
    k.copy_from_slice(&sk);
    n.copy_from_slice(&nonce);
    (k, n)
}

/// `GNUNET_CRYPTO_aead_encrypt`: XChaCha20-Poly1305 with the tag **appended**.
fn aead_encrypt(key: &[u8; 32], nonce: &[u8; 24], plaintext: &[u8]) -> Result<Vec<u8>, EcreError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .encrypt(XNonce::from_slice(nonce), plaintext)
        .map_err(|_| EcreError::EncryptionFailed)
}

// ---------------------------------------------------------------------------
// the CHK
// ---------------------------------------------------------------------------

/// A content hash key pair and the ciphertext it describes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chk {
    /// SHA-512 of the plaintext; the AEAD key and nonce derive from it.
    pub key: [u8; HASH_LEN],
    /// SHA-512 of the ciphertext; the DHT lookup id.
    pub query: [u8; HASH_LEN],
    /// The encrypted block, tag included.
    pub ciphertext: Vec<u8>,
}

impl Chk {
    /// Encode one block: hash the plaintext, derive, encrypt, hash the ciphertext.
    pub fn for_block(plaintext: &[u8]) -> Chk {
        let key = hash(plaintext);
        let (sk, nonce) = derive_aead(&key);
        let ciphertext =
            aead_encrypt(&sk, &nonce, plaintext).expect("a 32-byte key and 24-byte nonce are legal");
        let query = hash(&ciphertext);
        Chk {
            key,
            query,
            ciphertext,
        }
    }

    /// The ciphertext's length: plaintext plus the 16-byte tag.
    pub fn ciphertext_len(&self) -> usize {
        self.ciphertext.len()
    }

    /// The `key` as lowercase hex.
    pub fn key_hex(&self) -> String {
        hex(&self.key)
    }

    /// The `query` as lowercase hex.
    pub fn query_hex(&self) -> String {
        hex(&self.query)
    }
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        use std::fmt::Write;
        let _ = write!(s, "{x:02x}");
    }
    s
}

// ---------------------------------------------------------------------------
// the tree
// ---------------------------------------------------------------------------

/// A block's position: depth and its slot within that level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockId {
    /// The query hash this block is filed under.
    pub hash: [u8; HASH_LEN],
    /// The depth, 0 for a DBlock.
    pub depth: u32,
}

impl BlockId {
    /// The id a block is looked up by: its **query**, not its key.
    pub fn of_query(query: &[u8; HASH_LEN]) -> BlockId {
        BlockId {
            hash: *query,
            depth: 0,
        }
    }
}

/// A whole encoded file: its depth, its DBlocks in file order, and every IBlock's plaintext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    /// `compute_depth` for this length, always at least 1.
    pub depth: u32,
    /// The DBlocks, in file order.
    pub dblocks: Vec<Chk>,
    /// The IBlock payloads, child `query` values, 128 bytes each.
    ///
    /// In tree order: every depth-1 IBlock first, then depth 2, and so on, with the root last.
    /// Each payload is the plaintext that gets CHK-encoded to form that IBlock.
    pub iblock_payloads: Vec<Vec<u8>>,
    /// The root CHK: the last IBlock encoded, or the only DBlock's CHK for a depth-1 file.
    pub root: Chk,
}

impl Block {
    /// Encode a file's bytes into the ECRS tree.
    pub fn tree(data: &[u8]) -> Result<Block, EcreError> {
        if data.is_empty() {
            return Err(EcreError::EmptyFile);
        }
        let flen = data.len() as u64;
        let depth = compute_depth(flen);

        // Every DBlock, in file order.
        let mut dblocks = Vec::new();
        let mut offset = 0u64;
        while offset < flen {
            let size = calculate_block_size(flen, offset, 0);
            let block = &data[offset as usize..offset as usize + size];
            dblocks.push(Chk::for_block(block));
            offset += size as u64;
        }

        if depth == 1 {
            // "A depth of 1 means only a DBLOCK": the root IS the single DBlock's CHK.
            let root = dblocks[0].clone();
            return Ok(Block {
                depth,
                dblocks,
                iblock_payloads: Vec::new(),
                root,
            });
        }

        // Build each level's CHKs from the level below, remembering every payload so the tree is
        // inspectable. Level 0's CHKs are the DBlocks' queries.
        // Each level below is carried into the IBlock above as whole ContentHashKey structs:
        // 128 bytes of key||query per child, not the query alone. fs_tree.c passes
        // `&te->chk_tree[(depth-1) * CHK_PER_INODE]` - the entry array - as the IBlock's
        // plaintext, which is why `calculate_block_size` multiplies by sizeof(ContentHashKey).
        let mut level: Vec<([u8; HASH_LEN], [u8; HASH_LEN])> =
            dblocks.iter().map(|d| (d.key, d.query)).collect();
        let mut payloads = Vec::new();
        let mut root: Option<Chk> = None;

        for d in 1..depth {
            let mut next_level = Vec::new();
            let subtree = tree_compute_tree_size(d - 1);
            let group = subtree * CHK_PER_INODE;
            let mut base = 0u64;
            while base < flen {
                let take = ((flen - base).div_ceil(subtree)).min(CHK_PER_INODE) as usize;
                let mut payload = Vec::with_capacity(take * CHK_LEN);
                for (k, q) in level.drain(..take) {
                    payload.extend_from_slice(&k);
                    payload.extend_from_slice(&q);
                }
                let chk = Chk::for_block(&payload);
                next_level.push((chk.key, chk.query));
                payloads.push(payload);
                if d == depth - 1 {
                    root = Some(chk.clone());
                }
                base += group;
            }
            level = next_level;
        }

        Ok(Block {
            depth,
            dblocks,
            iblock_payloads: payloads,
            root: root.expect("a depth >= 2 tree always has a root"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_one_dblock_file_roots_at_its_dblock() {
        let data = vec![0u8; 100];
        let t = Block::tree(&data).unwrap();
        assert_eq!(t.depth, 1);
        assert_eq!(t.root, t.dblocks[0]);
        assert!(t.iblock_payloads.is_empty());
    }
}
