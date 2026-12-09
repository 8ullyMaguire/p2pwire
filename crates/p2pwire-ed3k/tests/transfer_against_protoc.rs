//! §12.2/§12.3 against `protoc` and against §7's own block arithmetic.
//!
//! Oracles (`protoc --encode=ed3k.v1.BlockRequest`, libprotoc 36.1):
//!
//! ```text
//! BlockRequest{offset 0,262144,524288; length 262144,262144,1000; raw}
//!   0a07 00808010808020 1208 808010808010e807 1801
//! Block{offset 524288, size 1000, plain 900}
//!   0880802010e807188407
//! ```
//!
//! Both `repeated` fields are packed, so agreement here is about packing as well as content.

use p2pwire_ed3k::transfer::{
    split_block, Block, BlockRequest, RangeError, BLOCK, MAX_OUTSTANDING,
};

fn protoc_request() -> BlockRequest {
    BlockRequest {
        offset: vec![0, 262_144, 524_288],
        length: vec![262_144, 262_144, 1000],
        raw: true,
    }
}

#[test]
fn blockrequest_matches_protoc() {
    let hex = "0a07008080108080201208808010808010e8071801";
    assert_eq!(
        hex::encode(protoc_request().encode()),
        hex,
        "packed offsets and lengths"
    );
    assert_eq!(
        BlockRequest::decode(&hex::decode(hex).unwrap()),
        Ok(protoc_request())
    );
}

#[test]
fn block_matches_protoc() {
    let hex = "0880802010e807188407";
    let want = Block {
        offset: 524_288,
        size: 1000,
        plain: Some(900),
    };
    assert_eq!(hex::encode(want.encode()), hex);
    assert_eq!(Block::decode(&hex::decode(hex).unwrap()), Ok(want));
}

#[test]
fn the_block_size_is_two_hundred_and_fifty_six_kib() {
    assert_eq!(BLOCK, 262_144);
    assert_eq!(MAX_OUTSTANDING, 16);
}

#[test]
fn a_range_is_one_block_and_the_last_is_the_rest() {
    // §12.2: "`length` that block's length: 256 KiB, or the rest of the file."
    let size = 2 * 262_144 + 1000;
    let ok = BlockRequest {
        offset: vec![0, 262_144, 524_288],
        length: vec![262_144, 262_144, 1000],
        raw: false,
    };
    assert_eq!(ok.validate(size), Ok(()));

    // A short middle block is not a block.
    let bad = BlockRequest {
        offset: vec![0],
        length: vec![1000],
        raw: false,
    };
    assert_eq!(
        bad.validate(size),
        Err(RangeError::BadLength {
            offset: 0,
            length: 1000,
            file_size: size
        })
    );
}

#[test]
fn offsets_must_be_aligned_and_below_the_file_size() {
    let size = 300_000;
    let unaligned = BlockRequest {
        offset: vec![1],
        length: vec![262_144],
        raw: false,
    };
    assert_eq!(unaligned.validate(size), Err(RangeError::Unaligned(1)));

    let past = BlockRequest {
        offset: vec![524_288],
        length: vec![262_144],
        raw: false,
    };
    assert_eq!(
        past.validate(size),
        Err(RangeError::PastEnd {
            offset: 524_288,
            file_size: size
        })
    );
}

#[test]
fn the_counts_must_match_and_no_block_may_repeat() {
    let size = 1_000_000;
    let mismatch = BlockRequest {
        offset: vec![0, 262_144],
        length: vec![262_144],
        raw: false,
    };
    assert_eq!(
        mismatch.validate(size),
        Err(RangeError::CountMismatch {
            offset: 2,
            length: 1
        })
    );

    let twice = BlockRequest {
        offset: vec![0, 0],
        length: vec![262_144, 262_144],
        raw: false,
    };
    assert_eq!(twice.validate(size), Err(RangeError::Duplicate(0)));
}

#[test]
fn sixteen_ranges_is_the_limit() {
    // §12.2 (initial): "up to 16 ranges may be outstanding".
    let size = 17 * 262_144;
    let sixteen = BlockRequest {
        offset: (0..16).map(|i| i as u64 * 262_144).collect(),
        length: vec![262_144; 16],
        raw: false,
    };
    assert_eq!(sixteen.validate(size), Ok(()));

    let seventeen = BlockRequest {
        offset: (0..17).map(|i| i as u64 * 262_144).collect(),
        length: vec![262_144; 17],
        raw: false,
    };
    assert_eq!(
        seventeen.validate(size),
        Err(RangeError::TooManyOutstanding(17))
    );
}

#[test]
fn a_block_length_is_the_range_or_the_plain_size() {
    // §12.3: `plain` (compressed) or `size` (not) equals the range's length; `size` <= 256 KiB.
    let uncompressed = Block {
        offset: 0,
        size: 1000,
        plain: None,
    };
    assert_eq!(uncompressed.check_length(1000), Ok(()));
    assert!(uncompressed.check_length(999).is_err());

    let compressed = Block {
        offset: 0,
        size: 400,
        plain: Some(1000),
    };
    assert_eq!(
        compressed.check_length(1000),
        Ok(()),
        "the PLAIN length is the range's, not the compressed size"
    );
    assert!(
        compressed.check_length(400).is_err(),
        "400 is the compressed size"
    );

    let too_big = Block {
        offset: 0,
        size: 262_145,
        plain: None,
    };
    assert!(too_big.check_length(262_145).is_err(), "size over 256 KiB");
}

#[test]
fn the_payload_sits_outside_the_frame_and_is_split_by_size() {
    // §12.3: "Frame is followed by exactly `size` bytes, outside the protobuf body."
    let header = Block {
        offset: 0,
        size: 4,
        plain: None,
    };
    let buf = [0xde, 0xad, 0xbe, 0xef, 0x01, 0x02];
    let (payload, rest) = split_block(&header, &buf).expect("four bytes present");
    assert_eq!(payload, &[0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(
        rest,
        &[0x01, 0x02],
        "the next frame starts after exactly size bytes"
    );

    // A five-byte header against the four-byte prefix: short. (The six-byte buffer above
    // would have satisfied `size: 5`, which is what the first version of this test got
    // wrong.)
    let short = Block {
        offset: 0,
        size: 5,
        plain: None,
    };
    assert!(
        split_block(&short, &buf[..4]).is_err(),
        "four bytes cannot satisfy size = 5"
    );
}

#[test]
fn the_unpacked_form_of_each_repeated_field_is_accepted() {
    // §0: "a reader MUST accept any valid encoding". Field 1 unpacked: 0x08 per entry.
    let unpacked = hex::decode("08000880801008808020").unwrap();
    let r = BlockRequest::decode(&unpacked).expect("unpacked offsets parse");
    assert_eq!(r.offset, vec![0, 262_144, 524_288]);
    assert!(r.length.is_empty());
}
