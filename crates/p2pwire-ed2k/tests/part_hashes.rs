//! `PartHashes` bounds, and the rule that a one-part file's hash *is* that part's hash.
//!
//! eMule gives a file of exactly one part two part hashes (the second of the empty tail),
//! and the `ed2k://` link carries `MD4(part0 ‖ part1)` — not `MD4(part0)` and not `part0`.

use p2pwire_ed2k::hash::{file_hash, hash_file, PartHashes, PART_SIZE};

fn zeros(n: usize) -> Vec<u8> {
    vec![0u8; n]
}

#[test]
fn a_one_part_file_has_two_hashes_and_the_second_is_the_empty_part() {
    let (file, parts): (_, PartHashes) = hash_file(&zeros(PART_SIZE));
    assert_eq!(
        parts.len(),
        2,
        "a file of exactly one part also has the empty tail"
    );
    assert!(!parts.is_empty());
    assert!(parts.get(0).is_some());
    assert!(parts.get(1).is_some(), "the empty tail part exists");
    assert!(parts.get(2).is_none(), "there is no third part");
    assert_ne!(
        parts.get(0),
        parts.get(1),
        "the tail is not a repeat of the head"
    );

    // The tail is the hash of no bytes at all, which is the single part of the empty file.
    let (_, empty) = hash_file(&[]);
    assert_eq!(empty.len(), 1, "an empty file is one empty part");
    assert!(!empty.is_empty());
    assert!(empty.get(1).is_none());
    assert_eq!(parts.get(1), empty.get(0));

    // Two parts mean the file hash is MD4 over both, so it cannot equal the first part.
    assert_ne!(file.0, *parts.get(0).unwrap());
}

#[test]
fn a_file_inside_one_part_is_its_own_part_hash() {
    for n in [1usize, 1000, PART_SIZE - 1] {
        let data = zeros(n);
        let (file, parts) = hash_file(&data);
        // One part, not two: the empty tail is written only when the size is a whole
        // multiple of the part size, which `1/9728000 + 1` gives for a file of exactly
        // one part and for no smaller file.
        assert_eq!(parts.len(), 1, "{n} bytes is a single part");
        assert!(parts.get(1).is_none());
        assert_eq!(
            file.0,
            *parts.get(0).unwrap(),
            "{n} bytes: the file hash is the part hash"
        );
    }
    let (file, parts) = hash_file(&zeros(PART_SIZE + 1));
    assert_eq!(parts.len(), 2);
    assert_ne!(
        file.0,
        *parts.get(0).unwrap(),
        "two non-empty parts are folded"
    );
    assert_eq!(file, hash_file(&zeros(PART_SIZE + 1)).0);
    assert_eq!(file_hash(&zeros(PART_SIZE + 1)), file);
}
