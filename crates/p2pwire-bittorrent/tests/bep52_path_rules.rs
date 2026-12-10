//! BEP 52's path rules, as refusals.
//!
//! "`.` and `..` must be sanitized since they could lead to directory traversal attacks and
//! conflicting path descriptions." This crate's strict reading is to refuse rather than rename,
//! which only means anything if each refusal is exercised — a reader that accepts `..` is a
//! torrent that writes outside the download directory, and a reader that accepts a `/` inside
//! an element is the same hole by another spelling.
//!
//! The nested case is the one worth stating separately: the top-level walk checks its own
//! elements, and every directory recursion checks the ones it descends into. A torrent that
//! hides `..` one level down is the ordinary attack.

use p2pwire_bittorrent::bencode::Value;
use p2pwire_bittorrent::v2::{walk_file_tree, TreeError};

fn bytes(s: &str) -> Value {
    Value::Bytes(s.as_bytes().to_vec())
}

/// A file node: the `""` key holding `length`, and optionally a 32-byte `pieces root`.
fn file(length: i64) -> Value {
    Value::Dict(vec![(
        Vec::new(),
        Value::Dict(vec![(b"length".to_vec(), Value::Int(length))]),
    )])
}

#[test]
fn each_odd_path_element_is_refused_by_name() {
    for bad in ["", ".", "..", "a/b", "a\0b"] {
        let tree = Value::Dict(vec![(bad.as_bytes().to_vec(), file(1))]);
        match walk_file_tree(&tree) {
            Err(TreeError::BadPathElement(reported)) => {
                assert_eq!(reported, bad, "the refusal names the element it refused")
            }
            other => panic!("{bad:?} was accepted: {other:?}"),
        }
    }
}

#[test]
fn a_nested_dotdot_is_refused_too() {
    // The top level is a legal name; the traversal attempt sits one directory down.
    let tree = Value::Dict(vec![(
        b"dir".to_vec(),
        Value::Dict(vec![(b"..".to_vec(), file(7))]),
    )]);
    assert_eq!(
        walk_file_tree(&tree),
        Err(TreeError::BadPathElement("..".into()))
    );

    let slash = Value::Dict(vec![(
        b"dir".to_vec(),
        Value::Dict(vec![(b"sub/name".to_vec(), file(7))]),
    )]);
    assert_eq!(
        walk_file_tree(&slash),
        Err(TreeError::BadPathElement("sub/name".into()))
    );
}

#[test]
fn a_legal_tree_still_walks_with_its_full_path() {
    // Two levels, one file, a zero-length file that BEP 52 allows.
    let tree = Value::Dict(vec![
        (b"a".to_vec(), file(0)),
        (b"dir".to_vec(), Value::Dict(vec![(b"b".to_vec(), file(3))])),
    ]);
    let files = walk_file_tree(&tree).expect("legal names");
    assert_eq!(files.len(), 2);
    assert_eq!(files[0].path, vec!["a".to_string()]);
    assert_eq!(files[0].length, 0, "a zero-length file is legal");
    assert_eq!(files[1].path, vec!["dir".to_string(), "b".to_string()]);
    assert_eq!(files[1].length, 3);
}
