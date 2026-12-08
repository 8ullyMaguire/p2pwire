//! Cross-check the eD2K hash against an **independent implementation**.
//!
//! `rhash -E` computes the eDonkey message digest from its own code, not from
//! ours. Its values are pinned below, so this suite runs without `rhash`
//! installed — the values are the evidence, and they came from a different
//! implementation than the one under test. An implementation checked only
//! against itself proves it is self-consistent, not that it is right.
//!
//! Regenerate every value with:
//!
//! ```text
//! python3 -c "open('tiny.bin','wb').write(b'ed2k test vector')"
//! rhash -E --simple tiny.bin
//! ```
//!
//! and for the part-sized files, the `pattern()` byte stream below. The rules
//! these vectors pin — `+1` parts, one-part files not re-hashed — are also stated
//! in aMule's `src/GapList.cpp` (`m_iPartCount = fileSize / PARTSIZE + 1`).

use p2pwire_ed2k::{hash_file, part_count, PART_SIZE};

/// byte i = (i * 7) mod 251
fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * 7) % 251) as u8).collect()
}

#[test]
fn an_empty_file_matches_rhash() {
    // rhash -E --simple empty.bin = 31d6cfe0d16ae931b73c59d7e0c089c0
    // One empty part; the hash is MD4("").
    let (file, parts) = hash_file(b"");
    assert_eq!(parts.len(), 1);
    assert_eq!(file.to_hex(), "31d6cfe0d16ae931b73c59d7e0c089c0");
}

#[test]
fn a_sixteen_byte_file_matches_rhash() {
    // rhash -E --simple tiny.bin = 75f848f6ca48a955a2cf94022db69af4
    //
    // Under one part: the file hash is MD4(file) with no second pass.
    let data = b"ed2k test vector";
    let (file, parts) = hash_file(data);
    assert_eq!(parts.len(), 1);
    assert_eq!(file.to_hex(), "75f848f6ca48a955a2cf94022db69af4");
}

#[test]
fn exactly_one_part_matches_rhash() {
    // rhash -E --simple onepart.bin = 846cff3c242abbf7a5282d3af2762c04
    //
    // A file of exactly 9,728,000 bytes has TWO parts: the full part and an empty
    // trailing one. Its file hash is MD4(MD4(that part) ‖ MD4("")), which is NOT
    // MD4(MD4(that part)). This vector is the one that catches a `+ 1` that was
    // left out.
    let data = pattern(PART_SIZE);
    assert_eq!(part_count(data.len() as u64), 2);
    let (file, parts) = hash_file(&data);
    assert_eq!(parts.len(), 2);
    assert_eq!(file.to_hex(), "846cff3c242abbf7a5282d3af2762c04");
}

#[test]
fn one_byte_past_the_part_boundary_matches_rhash() {
    // rhash -E --simple tail.bin = 4c858b0080aff0e7a628d7badf301640
    //
    // The classic boundary bug: an implementation that rounds down, or that
    // folds the tail into the first part, gets a different value.
    let data = pattern(PART_SIZE + 1);
    assert_eq!(part_count(data.len() as u64), 2);
    let (file, parts) = hash_file(&data);
    assert_eq!(parts.len(), 2, "the one-byte tail is its own part");
    assert_eq!(file.to_hex(), "4c858b0080aff0e7a628d7badf301640");
}

#[test]
fn exactly_two_parts_matches_rhash() {
    // rhash -E --simple twopart.bin = 8ca599398967481ece051baab4140b57
    //
    // 19,456,000 bytes = 2 * PART_SIZE → THREE part hashes, the last empty.
    let data = pattern(PART_SIZE * 2);
    assert_eq!(part_count(data.len() as u64), 3);
    let (file, parts) = hash_file(&data);
    assert_eq!(parts.len(), 3);
    assert_eq!(file.to_hex(), "8ca599398967481ece051baab4140b57");
}

#[test]
fn two_parts_plus_one_byte_matches_rhash() {
    // rhash -E --simple twopartplus.bin = dcfc1ddebc17cea8062e6b986c3d6fb1
    let data = pattern(PART_SIZE * 2 + 1);
    assert_eq!(part_count(data.len() as u64), 3);
    let (file, parts) = hash_file(&data);
    assert_eq!(parts.len(), 3);
    assert_eq!(file.to_hex(), "dcfc1ddebc17cea8062e6b986c3d6fb1");
}

#[test]
fn a_part_hash_does_not_depend_on_what_follows_it() {
    // Pinned by construction, but worth stating: the first part of a long file is
    // hashed on its own bytes only, which is what lets a peer verify a part
    // without the rest of the file.
    let one = pattern(PART_SIZE);
    let longer = pattern(PART_SIZE + 5000);
    let (_, a) = hash_file(&one);
    let (_, b) = hash_file(&longer);
    assert_eq!(a.0[0], b.0[0]);
}
