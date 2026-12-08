//! The file hash tree (§7.2, §12.4).
//!
//! A file is one BLAKE3 tree over its bytes; a **block** is 256 KiB = 256
//! chunks, so block 0 is chunks 0..256, block 1 is chunks 256..512, and so on.
//! A block's chaining value is that of its subtree *inside the file*: its chunks
//! keep their file position as BLAKE3's chunk counter, so a block is not hashed
//! as if it were a standalone file.
//!
//! The tree above the blocks is built by [`node`]: level `k` holds
//! `count(k) = ceil(count(k-1)/2)` nodes, and a partnerless last node is carried
//! up unchanged — which puts the largest power of two on the left, exactly as
//! BLAKE3 does.

use blake3::hazmat::{merge_subtrees_non_root, merge_subtrees_root, HasherExt};
use blake3::{Hasher, CHUNK_LEN};

/// A block is 256 KiB.
pub const BLOCK: usize = 256 * 1024;

/// Chunks per block: BLAKE3's chunk is 1 KiB.
pub const CHUNKS_PER_BLOCK: u64 = (BLOCK / CHUNK_LEN) as u64;

pub type Cv = [u8; 32];

/// The file's root: its BLAKE3 hash.
pub fn root(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// `H` of the empty input — the root of a zero-byte file (§12.4).
pub fn empty_root() -> [u8; 32] {
    *blake3::hash(b"").as_bytes()
}

/// The chaining value of one block, positioned at its chunk counter in the file.
///
/// For a one-block file this is also the file's root (no tree above it).
pub fn block_cv(block: &[u8], index: u64) -> Cv {
    let mut hasher = Hasher::new();
    hasher.set_input_offset(index * BLOCK as u64);
    hasher.update(block);
    if index == 0 {
        // A single block that is the whole file finalises as a root, which is
        // what blake3::hash of that block gives.
        *hasher.finalize().as_bytes()
    } else {
        hasher.finalize_non_root()
    }
}

/// The chaining value of block `index` of a whole file.
///
/// For a file of one block this equals [`root`] of the file.
pub fn block_cv_of(data: &[u8], index: usize) -> Cv {
    let start = index * BLOCK;
    let end = (start + BLOCK).min(data.len());
    let slice = &data[start..end];
    if index == 0 && data.len() <= BLOCK {
        return root(data);
    }
    let mut hasher = Hasher::new();
    hasher.set_input_offset(start as u64);
    hasher.update(slice);
    hasher.finalize_non_root()
}

/// `parent(left, right)` without the root flag — BLAKE3's parent node function.
pub fn parent(a: &Cv, b: &Cv) -> Cv {
    merge_subtrees_non_root(a, b, blake3::hazmat::Mode::Hash)
}

/// The number of blocks: `ceil(size / 256 KiB)`, and 1 for a non-empty smaller
/// file; 0 for an empty file.
pub fn block_count(size: usize) -> usize {
    if size == 0 {
        0
    } else {
        size.div_ceil(BLOCK)
    }
}

/// One level's node count, starting from the block count.
pub fn level_counts(n: usize) -> Vec<usize> {
    let mut counts = vec![n];
    let mut c = n;
    while c > 1 {
        c = c.div_ceil(2);
        counts.push(c);
    }
    counts
}

/// `node(k, j)` for a whole file, computed from its block chaining values.
///
/// `level0` is the block chaining values in order.
pub fn node(level0: &[Cv], k: usize, j: usize) -> Option<Cv> {
    if k == 0 {
        return level0.get(j).copied();
    }
    let left = node(level0, k - 1, 2 * j)?;
    match node(level0, k - 1, 2 * j + 1) {
        Some(right) => Some(parent(&left, &right)),
        None => Some(left),
    }
}

/// Build the proof for blocks `first .. first+count` (§12.4).
///
/// The receiver rebuilds level by level to the root; the values come in level
/// order, and within a level left sibling before right.
pub fn proof(level0: &[Cv], first: usize, count: usize) -> Vec<Cv> {
    let n = level0.len();
    if count == 0 || first + count > n {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut a = first;
    let mut b = first + count - 1;
    let levels = level_counts(n).len();
    // Up to the level below the root.
    for k in 0..levels.saturating_sub(1) {
        if a % 2 == 1 {
            if let Some(v) = node(level0, k, a - 1) {
                out.push(v);
            }
        }
        if b % 2 == 0 {
            if let Some(v) = node(level0, k, b + 1) {
                out.push(v);
            }
        }
        a /= 2;
        b /= 2;
    }
    out
}

/// Rebuild the root from the chaining values a `HashAnswer` carries and its
/// proof. Returns `None` when the values cannot lead to a root (§12.4: such an
/// answer is discarded and the node is not used as a source of that file).
///
/// The proof is consumed in the order §12.4 defines — per level, the left sibling
/// of the range's first node, then the right sibling of its last. Walking the
/// range level by level and reaching for a sibling only when the range does not
/// cover it makes that order fall out, instead of encoding the order twice and
/// hoping the two encodings agree.
pub fn verify_range(
    level0_len: usize,
    first: usize,
    count: usize,
    cvs: &[Cv],
    proof: &[Cv],
) -> Option<Cv> {
    let n = level0_len;
    if count == 0 || first + count > n || cvs.len() != count {
        return None;
    }
    let counts = level_counts(n);
    let mut level: Vec<Cv> = cvs.to_vec();
    let mut a = first;
    let mut b = first + count - 1;
    let mut p = 0usize;

    for k in 0..counts.len().saturating_sub(1) {
        let nodes_here = counts[k];
        let parents_are_root = k + 1 == counts.len() - 1;
        let mut next: Vec<Cv> = Vec::with_capacity(counts[k + 1]);

        for j in (a / 2)..=(b / 2) {
            let li = 2 * j;
            let ri = 2 * j + 1;

            let left = if li >= a && li <= b {
                level[li - a]
            } else {
                let v = *proof.get(p)?;
                p += 1;
                v
            };

            let right = if ri >= a && ri <= b {
                Some(level[ri - a])
            } else if ri < nodes_here {
                // The sibling exists on this level but lies outside the range.
                let v = *proof.get(p)?;
                p += 1;
                Some(v)
            } else {
                // No partner: the last node of an odd-count level, carried up.
                None
            };

            match right {
                Some(r) => next.push(if parents_are_root {
                    *merge_subtrees_root(&left, &r, blake3::hazmat::Mode::Hash).as_bytes()
                } else {
                    parent(&left, &r)
                }),
                None => next.push(left),
            }
        }

        level = next;
        a /= 2;
        b /= 2;
    }

    if level.len() != 1 || p != proof.len() {
        return None; // a wrong number of proof values means the answer is lying
    }
    Some(level[0])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The vector file: byte i = (i / 256) mod 251.
    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| ((i / 256) % 251) as u8).collect()
    }


    #[test]
    fn the_five_block_vector_holds() {
        // vectors-v1.md § Hash tree and proof.
        let data = pattern(5 * BLOCK);
        assert_eq!(
            hex::encode(root(&data)),
            "103f4e723c6f36531b9d0be6e48c8c9187dfd7a6f98917a9ca878b43bc52859b"
        );
        let want = [
            "55fa1e24fe29ec733b4284907b56f6edbd29953e05ddeda395c1884a29c4f629",
            "c2327d70dd6e9a16c8051575c71c3adae1af7d9b0736f4c570dcaffe1f843217",
            "c72ee4be107d937ea63c084d0096fc27e88db20f1227969b81d5e78df4e26106",
            "4fdce0b1b798a557dc132967756a01110658514a0318049cf95a782e67723c5b",
            "ef30e2d4dcfd7ba4a87bd65cb623dec592128ef71fe9f249c8e6c9d9fa362454",
        ];
        for (i, w) in want.iter().enumerate() {
            assert_eq!(hex::encode(block_cv_of(&data, i)), *w, "block {i} chaining value");
        }
    }

    #[test]
    fn the_proof_for_blocks_1_to_3_is_block_0_then_block_4() {
        let data = pattern(5 * BLOCK);
        let cvs: Vec<Cv> = (0..5).map(|i| block_cv_of(&data, i)).collect();
        let p = proof(&cvs, 1, 3);
        assert_eq!(p.len(), 2, "level 0 gives b0, level 2 gives b4");
        assert_eq!(p[0], cvs[0], "level 0: a(0)=1 is odd, left sibling is block 0");
        assert_eq!(p[1], cvs[4], "level 2: b(2)=0 is even and node(2,1) exists");
    }

    #[test]
    fn a_full_request_has_an_empty_proof() {
        let data = pattern(5 * BLOCK);
        let cvs: Vec<Cv> = (0..5).map(|i| block_cv_of(&data, i)).collect();
        assert!(proof(&cvs, 0, 5).is_empty(), "a request for all blocks proves nothing");
    }

    #[test]
    fn one_block_files_root_is_the_block_hash() {
        // n = 1, 100,000 bytes.
        let data = pattern(100_000);
        assert_eq!(
            hex::encode(root(&data)),
            "f3eadfdb1a885faeaf4de1e409a3bc50ad12c2f6f9264014b208d4ed87233318"
        );
        assert_eq!(block_count(data.len()), 1);
    }

    #[test]
    fn two_blocks_with_a_one_byte_tail() {
        // n = 2, last block of 1 byte, 262,145 bytes.
        let data = pattern(262_145);
        assert_eq!(block_count(data.len()), 2);
        assert_eq!(
            hex::encode(root(&data)),
            "fad1c29152879b677f8ca0b2f7cae5a934bc0ebfb5ee642095723f09e5caa752"
        );
        assert_eq!(
            hex::encode(block_cv_of(&data, 1)),
            "008be304b1866b26902531c83fedb08abe9562846894bdabd10b65dc1e7d4092"
        );
    }

    #[test]
    fn six_blocks_with_a_short_last_block() {
        // n = 6, last block of 1,000 bytes, 1,311,720 bytes.
        let data = pattern(1_311_720);
        assert_eq!(block_count(data.len()), 6);
        assert_eq!(
            hex::encode(root(&data)),
            "366dcda67caf63f9543a3f491264b7d5940cffbda5cae4545e3c8b60b4e1f07c"
        );
        let cvs: Vec<Cv> = (0..6).map(|i| block_cv_of(&data, i)).collect();
        assert_eq!(
            hex::encode(cvs[5]),
            "3deff90b9cee8a4d628340dfef60012d2eb4b3612151f7d669d414b26e75ed03"
        );
        assert_eq!(
            hex::encode(node(&cvs, 1, 0).unwrap()),
            "b995408e0a6ca938a3edc97104bed5fe6ad5874b7258c60c1b528cbd156f9b46"
        );
        assert_eq!(
            hex::encode(node(&cvs, 1, 1).unwrap()),
            "cda2d0b3b269d459ef7ab19fd910369ade8c6069619d9d37c34e75ff5e549c3b"
        );
        assert_eq!(
            hex::encode(node(&cvs, 1, 2).unwrap()),
            "0dc1265adedc6f1edb4ecc06a4573c4f22fc823eb4e86c863d356532907275cc"
        );
        assert_eq!(
            hex::encode(node(&cvs, 2, 0).unwrap()),
            "4fc7bcf5a5e19a22ea31568aedf995deb92e6958fccbbe9a321a5bab2ab3229c"
        );
    }

    #[test]
    fn the_six_block_proofs_are_the_documented_ones() {
        let data = pattern(1_311_720);
        let cvs: Vec<Cv> = (0..6).map(|i| block_cv_of(&data, i)).collect();

        let p = proof(&cvs, 4, 1);
        assert_eq!(p.len(), 2);
        assert_eq!(p[0], cvs[5], "block 5 is its right sibling");
        assert_eq!(p[1], node(&cvs, 2, 0).unwrap(), "then node(2,0)");

        let p = proof(&cvs, 5, 1);
        assert_eq!(p.len(), 2);
        assert_eq!(p[0], cvs[4]);
        assert_eq!(p[1], node(&cvs, 2, 0).unwrap());

        let p = proof(&cvs, 2, 2);
        assert_eq!(p.len(), 2);
        assert_eq!(p[0], node(&cvs, 1, 0).unwrap(), "level 0 gives nothing");
        assert_eq!(p[1], node(&cvs, 2, 1).unwrap());
    }

    #[test]
    fn seven_full_blocks() {
        // n = 7, 1,835,008 bytes.
        let data = pattern(1_835_008);
        assert_eq!(block_count(data.len()), 7);
        assert_eq!(
            hex::encode(root(&data)),
            "9d4d65ac18d289c0d8e9ef167f9b617c597e4b5ecf33c8694c66eb18ff716850"
        );
        let cvs: Vec<Cv> = (0..7).map(|i| block_cv_of(&data, i)).collect();
        assert_eq!(
            hex::encode(cvs[5]),
            "a9f6c52110a54d213b4b3d27f5cb4c1b505ebcfbaa1ee76a1bdf30dc471131b4"
        );
        assert_eq!(
            hex::encode(cvs[6]),
            "7baa8a204d9b5e9dbfe9126412dce614161d2e2f177d421f9864d33243aebbd6"
        );
        assert_eq!(
            hex::encode(node(&cvs, 1, 2).unwrap()),
            "355174190d08ecb96bc7fc429f2cea030a7a5b317916fa22edf322e1a2026726"
        );
        assert_eq!(
            hex::encode(node(&cvs, 2, 1).unwrap()),
            "f8115cfd612632625f36304c774e3f6721b1bca575fe9db87595bbdd88122598"
        );

        let p = proof(&cvs, 6, 1);
        assert_eq!(p[0], node(&cvs, 1, 2).unwrap());
        assert_eq!(p[1], node(&cvs, 2, 0).unwrap());

        let p = proof(&cvs, 5, 1);
        assert_eq!(p[0], cvs[4]);
        assert_eq!(p[1], cvs[6], "block 6 carried up as node(1,3)");
        assert_eq!(p[2], node(&cvs, 2, 0).unwrap());

        assert!(proof(&cvs, 0, 7).is_empty());
    }

    #[test]
    fn an_empty_file_has_the_empty_root_and_no_blocks() {
        assert_eq!(block_count(0), 0);
        assert_eq!(root(b""), empty_root());
    }

    #[test]
    fn every_range_of_every_size_walks_back_to_the_root() {
        // The proof walk, over all shapes the vectors cover plus the awkward
        // ones: a range at an odd start, a lone node, the carried-up tail.
        for (len, blk) in [(1usize, 100_000usize), (2, 262_145), (5, 5 * BLOCK), (6, 1_311_720), (7, 1_835_008)] {
            let data = pattern(blk);
            let cvs: Vec<Cv> = (0..len).map(|i| block_cv_of(&data, i)).collect();
            let want = root(&data);
            for first in 0..len {
                for count in 1..=(len - first) {
                    let p = proof(&cvs, first, count);
                    let got = verify_range(len, first, count, &cvs[first..first + count], &p)
                        .unwrap_or_else(|| panic!("n={len} first={first} count={count}: no root"));
                    assert_eq!(
                        hex::encode(got),
                        hex::encode(want),
                        "n={len} first={first} count={count}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_corrupted_proof_does_not_reach_the_root() {
        // The negative half: a verifier that accepts everything would pass the
        // test above. Flip one proof byte and the walk must fail.
        let data = pattern(5 * BLOCK);
        let cvs: Vec<Cv> = (0..5).map(|i| block_cv_of(&data, i)).collect();
        let want = root(&data);
        let mut p = proof(&cvs, 1, 3);

        let mut bad = p.clone();
        bad[0][0] ^= 0xff;
        let got = verify_range(5, 1, 3, &cvs[1..4], &bad).unwrap();
        assert_ne!(hex::encode(got), hex::encode(want), "a flipped sibling must not verify");

        // a proof with a value removed cannot be walked at all
        p.pop();
        assert!(verify_range(5, 1, 3, &cvs[1..4], &p).is_none(), "a short proof must not verify");
    }

    #[test]
    fn a_wrong_chaining_value_does_not_reach_the_root() {
        let data = pattern(5 * BLOCK);
        let cvs: Vec<Cv> = (0..5).map(|i| block_cv_of(&data, i)).collect();
        let p = proof(&cvs, 1, 3);
        let mut c = cvs[1..4].to_vec();
        c[0][0] ^= 0x01;
        let got = verify_range(5, 1, 3, &c, &p).unwrap();
        assert_ne!(hex::encode(got), hex::encode(root(&data)));
    }

    #[test]
    fn a_range_outside_the_file_is_refused() {
        let data = pattern(5 * BLOCK);
        let cvs: Vec<Cv> = (0..5).map(|i| block_cv_of(&data, i)).collect();
        assert!(verify_range(5, 4, 2, &cvs[4..5], &[]).is_none(), "first+count > n");
        assert!(verify_range(5, 0, 0, &[], &[]).is_none(), "count 0");
    }

    #[test]
    fn level_counts_halve_from_the_block_count() {
        assert_eq!(level_counts(5), vec![5, 3, 2, 1]);
        assert_eq!(level_counts(1), vec![1]);
        assert_eq!(level_counts(2), vec![2, 1]);
        assert_eq!(level_counts(7), vec![7, 4, 2, 1]);
    }
}
