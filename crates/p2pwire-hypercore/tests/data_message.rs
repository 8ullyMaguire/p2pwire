//! The `data` message: which flag each field rides on, and where the message ends.
//!
//! Expected wire bytes are written out by hand from the schema, not produced by calling
//! `encode` — otherwise the two would agree on any flag assignment.

use p2pwire_hypercore::{Data, DataBlock, DataHash, Node};

fn node(index: u64, size: u64, byte: u8) -> Node {
    Node {
        index,
        size,
        hash: [byte; 32],
    }
}

fn empty_data() -> Data {
    Data {
        request: 1,
        fork: 2,
        block: None,
        hash: None,
        manifest: None,
    }
}

#[test]
fn each_field_rides_on_its_own_flag() {
    // flags, request, fork, then the field. block is bit 0 (1), hash is bit 1 (2) and the
    // manifest is bit 4 (16) — not bit 1, which is what a hash announced as a manifest would say.
    assert_eq!(empty_data().encode(), [0x00, 0x01, 0x02]);

    let block_only = Data {
        block: Some(DataBlock {
            index: 4,
            value: b"hi".to_vec(),
            nodes: Vec::new(),
        }),
        ..empty_data()
    };
    assert_eq!(
        block_only.encode(),
        [0x01, 0x01, 0x02, 0x04, 0x02, b'h', b'i', 0x00]
    );

    let hash_only = Data {
        hash: Some(DataHash {
            index: 3,
            nodes: Vec::new(),
        }),
        ..empty_data()
    };
    assert_eq!(hash_only.encode(), [0x02, 0x01, 0x02, 0x03, 0x00]);

    let manifest_only = Data {
        manifest: Some(vec![0xaa, 0xbb]),
        ..empty_data()
    };
    assert_eq!(manifest_only.encode(), [0x10, 0x01, 0x02, 0xaa, 0xbb]);

    // Both flags at once, so the flags byte is an OR and not a choice.
    let both = Data {
        block: Some(DataBlock {
            index: 0,
            value: Vec::new(),
            nodes: Vec::new(),
        }),
        hash: Some(DataHash {
            index: 0,
            nodes: Vec::new(),
        }),
        ..empty_data()
    };
    assert_eq!(both.encode()[0], 3);
}

#[test]
fn a_manifest_runs_to_the_end_of_the_buffer_and_nothing_else_does() {
    // The manifest has no length prefix: it is whatever follows the fixed part, so the message
    // ends at the end of the buffer.
    let wire = [0x10, 0x01, 0x02, 0xaa, 0xbb];
    let (msg, used) = Data::parse(&wire).expect("parse");
    assert_eq!(used, wire.len(), "the manifest is the rest of the buffer");
    assert_eq!(msg.manifest, Some(vec![0xaa, 0xbb]));

    // Without a manifest the message ends after its own fields, so a following message is not
    // swallowed: this buffer is a hash-only data message plus a stray byte.
    let mut wire = vec![0x02, 0x01, 0x02, 0x03, 0x00];
    wire.push(0xff);
    let (msg, used) = Data::parse(&wire).expect("parse");
    assert_eq!(
        used, 5,
        "five bytes, not six: the stray byte is somebody else's"
    );
    assert_eq!(msg.manifest, None);
    assert_eq!(
        msg.hash,
        Some(DataHash {
            index: 3,
            nodes: Vec::new()
        })
    );
}

#[test]
fn a_block_and_its_nodes_round_trip() {
    let block = Data {
        block: Some(DataBlock {
            index: 7,
            value: b"block bytes".to_vec(),
            nodes: vec![node(1, 32, 0x11), node(2, 64, 0x22)],
        }),
        ..empty_data()
    };
    let wire = block.encode();
    let (back, used) = Data::parse(&wire).expect("parse");
    assert_eq!(used, wire.len());
    assert_eq!(back, block);

    // A node is index, size, then exactly 32 hash bytes: 0x11 repeated is the second node's
    // hash and its last byte must be the 32nd, not a byte borrowed from the count.
    let last = *wire.last().expect("non-empty");
    assert_eq!(last, 0x22);
    assert_eq!(wire[wire.len() - 32..], [0x22; 32]);
}
