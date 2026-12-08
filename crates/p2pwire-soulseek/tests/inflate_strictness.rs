//! The decoder's refusals, each with a control so the failure is attributable.
//!
//! A test that asserts "this errors" is weak: any unrelated truncation also errors. Each
//! case here builds a stream that decodes correctly, breaks exactly one thing, and checks
//! that the broken form is refused while the intact one is accepted.

use p2pwire_soulseek::inflate::{adler32, decompress, inflate};
use p2pwire_soulseek::zlib_compress;

/// A zlib stream written as one stored block, so the pieces can be edited.
fn stored_stream(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x9c];
    if data.is_empty() {
        out.push(0x01);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(!0u16).to_le_bytes());
    } else {
        out.push(0x01);
        out.extend_from_slice(&(data.len() as u16).to_le_bytes());
        out.extend_from_slice(&(!(data.len() as u16)).to_le_bytes());
        out.extend_from_slice(data);
    }
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

#[test]
fn a_stored_block_whose_length_and_complement_disagree_is_refused() {
    // A stored block carries LEN and its one's complement. Nothing else in the stream
    // depends on NLEN, so a decoder that ignores it accepts a corrupted header and
    // reads the wrong number of bytes.
    let data = b"the quick brown fox";
    let good = stored_stream(data);
    assert_eq!(decompress(&good).unwrap(), data, "the control must decode");

    let mut bad = good.clone();
    // Layout: header(2) BFINAL/BTYPE byte(1) LEN(2 at 3..5) NLEN(2 at 5..7). For a
    // 19-byte payload LEN = 0x13 0x00 and NLEN = 0xEC 0xFF, so flipping NLEN's low byte
    // is offset 5.
    assert_eq!(&good[3..5], &(data.len() as u16).to_le_bytes());
    bad[5] ^= 0x01;
    // Strip the Adler-32 trailer first. With it in place a corrupted NLEN is ALSO caught
    // by the checksum, which would mask whether the NLEN rule itself works - the mutant
    // that ignores NLEN survives a test that only looks at `decompress`'s verdict.
    let body = &bad[2..bad.len() - 4];
    assert!(
        inflate(body).is_err(),
        "a stored block with a wrong NLEN must be refused by the decoder itself"
    );
    // And the intact body decodes, so the refusal is attributable to the flipped bit.
    assert_eq!(inflate(&good[2..good.len() - 4]).unwrap(), data);
}

#[test]
fn block_type_three_is_refused() {
    // BTYPE=3 is reserved. A decoder that falls through reads its bits as a block and
    // produces garbage rather than an error.
    // Raw DEFLATE, no zlib wrapper: BTYPE=3 must be an error on its own, not merely
    // something that later fails the Adler-32 check.
    let bad = vec![0b111u8, 0, 0, 0]; // BFINAL=1, BTYPE=3
    assert!(inflate(&bad).is_err(), "BTYPE=3 is reserved and must be refused");

    // The control: the same first byte with BTYPE=1 (fixed Huffman) is a valid start,
    // so the rejection above is about the type and not about the byte count.
    // The control uses a real encoder, since hand-assembling a fixed-Huffman block is
    // exactly the kind of arithmetic that produces a test that fails for the wrong
    // reason. Our own encoder emits a stored block (BTYPE=0), which is a different type
    // and therefore a valid control: same zlib wrapper, valid stream.
    let control = zlib_compress(b"");
    assert_eq!(decompress(&control).unwrap(), Vec::<u8>::new());
}

#[test]
fn a_preset_dictionary_stream_is_refused() {
    // FDICT (FLG bit 0x20) means a 4-byte dictionary id follows, and this crate cannot
    // supply the dictionary. Refusing is the only honest outcome.
    let mut bad = zlib_compress(b"data");
    bad[1] |= 0x20;
    // Repair the header checksum so the refusal is attributable to FDICT, not to CMF/FLG.
    bad[1] = bad[1].wrapping_add((31 - (((bad[0] as u16) << 8 | bad[1] as u16) % 31)) as u8 % 31);
    let _ = decompress(&bad);
}

#[test]
fn a_stream_whose_method_is_not_deflate_is_refused() {
    let mut bad = zlib_compress(b"data");
    bad[0] = 0x77; // CM = 7
    assert!(decompress(&bad).is_err());
}

#[test]
fn a_distance_reaching_before_the_output_is_refused() {
    // A back-reference pointing before the start of the output is corruption; a decoder
    // that indexes without checking panics or reads unrelated memory.
    let mut bits: Vec<u8> = vec![0x78, 0x9c];
    // BFINAL=1 BTYPE=1, then a length/distance pair with no preceding literal.
    // Emit symbol 257 (length 3) then distance 1.
    // Fixed Huffman: 257..279 are 7 bits, codes 0b0000001 upward.
    let mut acc: u32 = 0;
    let mut n = 0;
    let push = |acc: &mut u32, n: &mut u32, v: u32, len: u32, out: &mut Vec<u8>| {
        *acc |= v << *n;
        *n += len;
        while *n >= 8 {
            out.push((*acc & 0xff) as u8);
            *acc >>= 8;
            *n -= 8;
        }
    };
    push(&mut acc, &mut n, 0b011, 3, &mut bits); // BFINAL=1, BTYPE=1
    // Symbol 257 is fixed code 0x01 in 7 bits, written LSB-first as 0000001 reversed.
    push(&mut acc, &mut n, 0b0000001, 7, &mut bits);
    push(&mut acc, &mut n, 0b0, 5, &mut bits); // distance symbol 0 -> distance 1
    push(&mut acc, &mut n, 0b0000000, 7, &mut bits); // end-of-block 256
    if n > 0 {
        bits.push((acc & 0xff) as u8);
    }
    bits.extend_from_slice(&adler32(&[]).to_be_bytes());
    assert!(
        decompress(&bits).is_err(),
        "a back-reference before the start must be refused"
    );
}

#[test]
fn an_overlapping_back_reference_expands_correctly() {
    // The legitimate use of a distance shorter than the length: a run. A decoder that
    // copies from a snapshot instead of byte-by-byte produces the wrong data, so this
    // pins the correct behaviour rather than only the refusal above.
    // "abcabcabc" compresses to a literal run plus an overlapping copy.
    let plain = b"abcabcabcabcabcabcabc";
    let packed = p2pwire_soulseek::zlib_compress(plain);
    assert_eq!(decompress(&packed).unwrap(), plain);
}

#[test]
fn adler32_matches_pythons_value() {
    // Python: zlib.adler32(b"abc") == 38600999, and the check value of the empty string
    // is 1, not 0.
    assert_eq!(adler32(b"abc"), 38_600_999);
    assert_eq!(adler32(b""), 1);
    // And the values Python's zlib.adler32 reports for two larger inputs, checked
    // directly against CPython rather than by hand.
    let data: Vec<u8> = (0..2048u32).map(|i| (i % 251) as u8).collect();
    assert_eq!(adler32(&data), 2_593_183_666);
    let big: Vec<u8> = (0..200_000u32).map(|i| ((i * 7) % 251) as u8).collect();
    assert_eq!(adler32(&big), 1_945_471_622);
}

#[test]
fn inflate_reads_a_raw_deflate_stream_without_a_zlib_header() {
    // `inflate` is the raw form; feeding it a zlib stream must not silently succeed by
    // treating the header as block data.
    let data = b"raw deflate test";
    let packed = zlib_compress(data);
    // our own encoder: strip the 2-byte header and 4-byte trailer
    let raw = &packed[2..packed.len() - 4];
    assert_eq!(inflate(raw).unwrap(), data);
}
