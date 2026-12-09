//! The three BEP 52 rules that need a fixture the existing suite never built.

use p2pwire_bittorrent::bencode::Value;
use p2pwire_bittorrent::v2::{piece_root, sha256, walk_file_tree, TreeError};

/// A piece whose block count is not a power of two: the only shape that reaches the lone-node
/// fold in `parent_layer`, where a node with no sibling is combined with the zero hash on the
/// RIGHT (`sha256(node || 0)`), not on the left.
#[test]
fn a_lone_node_is_combined_with_the_zero_hash_on_the_right() {
    // 3 blocks of 16 KiB inside a 48 KiB piece: three leaves, one of which has no sibling.
    let piece = vec![7u8; 48 * 1024];
    let leaves: Vec<[u8; 32]> = piece.chunks(16 * 1024).map(sha256).collect();
    assert_eq!(leaves.len(), 3);
    let zero = [0u8; 32];

    let mut left = Vec::new();
    left.extend_from_slice(&leaves[0]);
    left.extend_from_slice(&leaves[1]);
    let h01 = sha256(&left);

    let mut tail = Vec::new();
    tail.extend_from_slice(&leaves[2]);
    tail.extend_from_slice(&zero); // the lone node first, the zero hash second
    let h2z = sha256(&tail);

    let mut top = Vec::new();
    top.extend_from_slice(&h01);
    top.extend_from_slice(&h2z);
    let expected = sha256(&top);

    assert_eq!(piece_root(&piece, 48 * 1024), expected);

    // And the other order is a different value, so the assertion can fail.
    let mut wrong = Vec::new();
    wrong.extend_from_slice(&zero);
    wrong.extend_from_slice(&leaves[2]);
    assert_ne!(sha256(&wrong), h2z);
}

fn file_node(length: i64) -> Value {
    Value::Dict(vec![(
        Vec::new(),
        Value::Dict(vec![(b"length".to_vec(), Value::Int(length))]),
    )])
}

#[test]
fn a_zero_length_file_is_legal() {
    // BEP 52 allows a zero-length file; it simply carries no `pieces root`.
    let tree = Value::Dict(vec![(b"empty.bin".to_vec(), file_node(0))]);
    let files = walk_file_tree(&tree).expect("a zero length file parses");
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].length, 0);
    assert_eq!(files[0].pieces_root, None);
}

#[test]
fn the_tree_root_may_not_itself_be_a_file() {
    // A root dict carrying BOTH a named child and an empty-name-with-length is the shape BEP 52
    // forbids, and it must be reported as that, not as a bad path element further down.
    let tree = Value::Dict(vec![
        (b"present.txt".to_vec(), file_node(5)),
        (
            Vec::new(),
            Value::Dict(vec![(b"length".to_vec(), Value::Int(7))]),
        ),
    ]);
    assert_eq!(walk_file_tree(&tree), Err(TreeError::RootIsAFile));
}
