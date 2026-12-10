//! The tree arithmetic's edges: a depth-1 tree is exactly 8 MiB, an offset past the end is zero
//! rather than an underflow, and a block that fits is a whole block.

use p2pwire_gnunet::{
    calculate_block_size, compute_depth, tree_compute_tree_size, CHK_LEN, CHK_PER_INODE,
    DBLOCK_SIZE,
};

#[test]
fn the_tree_sizes_are_the_documented_ones() {
    assert_eq!(tree_compute_tree_size(0), DBLOCK_SIZE as u64);
    assert_eq!(
        tree_compute_tree_size(1),
        DBLOCK_SIZE as u64 * CHK_PER_INODE,
        "a depth-1 tree covers 8 MiB"
    );
    assert_eq!(tree_compute_tree_size(1), 8 * 1024 * 1024);
}

#[test]
fn a_depth_is_the_smallest_that_covers_the_file() {
    assert_eq!(compute_depth(1), 1, "always at least one");
    assert_eq!(
        compute_depth(DBLOCK_SIZE as u64),
        1,
        "exactly one block is depth 1"
    );
    assert_eq!(
        compute_depth(DBLOCK_SIZE as u64 + 1),
        2,
        "one byte over is a second level"
    );
}

#[test]
fn an_offset_at_or_past_the_end_is_zero() {
    assert_eq!(calculate_block_size(1000, 1000, 0), 0, "at the end");
    assert_eq!(
        calculate_block_size(1000, 2000, 0),
        0,
        "past the end must not underflow"
    );
    assert_eq!(calculate_block_size(1000, 2000, 3), 0);
}

#[test]
fn a_block_that_fits_is_a_whole_block() {
    // A megabyte at depth 0 is 32 full blocks; the first one is untouched by the end of the file.
    let fsize = 1024 * 1024;
    assert_eq!(calculate_block_size(fsize, 0, 0), DBLOCK_SIZE);
    assert_eq!(calculate_block_size(fsize, 128, 0), DBLOCK_SIZE);
    // The last block is short.
    assert_eq!(
        calculate_block_size(fsize, fsize - 100, 0),
        100,
        "a hundred bytes left is a hundred bytes"
    );
}

#[test]
fn an_inode_holds_one_checksum_per_block_it_covers() {
    // At 8 MiB a depth-1 node covers 256 blocks exactly, so its block size is 256 checksums.
    let fsize = 8 * 1024 * 1024;
    assert_eq!(calculate_block_size(fsize, 0, 1), 256 * CHK_LEN);
    // An inode's size is fixed by its depth, not by the file: one byte over 8 MiB the first
    // inode still covers 256 blocks, and the extra byte belongs to the second inode.
    assert_eq!(calculate_block_size(fsize + 1, 0, 1), 256 * CHK_LEN);
    assert_eq!(
        calculate_block_size(fsize + 1, fsize, 1),
        CHK_LEN,
        "the byte past the first inode is a checksum of its own in the second"
    );
    // A short tail rounds up to a whole checksum, not down to nothing.
    let short = 32768 + 1;
    assert_eq!(
        calculate_block_size(short, 0, 1),
        2 * CHK_LEN,
        "two blocks of plaintext is two checksums"
    );
}
