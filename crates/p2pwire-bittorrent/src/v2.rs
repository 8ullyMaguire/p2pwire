//! BitTorrent v2 (BEP 52): the merkle tree over 16 KiB blocks, the file tree, and the v2 hash.
//!
//! Every rule here is taken from BEP 52 and the padding behaviour is checked against the BEP's
//! own reference generator. The parts that are easy to get subtly wrong:
//!
//! * **Leaves are 16 KiB SHA-256 blocks.** The last block may be short; it is hashed as-is.
//! * **The tree is padded with zero *hashes* to a power of two**, not with data. A node whose
//!   pair is missing is combined with the all-zero hash.
//! * **A file smaller than one piece pads to the next power of two of its BLOCK count**, not
//!   to the piece boundary. This is the one branch where the first piece differs from later
//!   ones, and BEP 52's reference implementation calls it out in a comment.
//! * **A parent is `sha256(left ‖ right)`** with no length prefix and no separation byte.
//! * **`piece layers` stores the layer whose hashes each cover one piece length**, and a file
//!   no larger than one piece contributes no entry at all.

use crate::bencode::Value;

/// BEP 52 fixes the leaf hash size at 16 KiB. A `piece length` smaller than this would make
/// the tree ill-defined, which is why the spec requires at least 16 KiB.
pub const BLOCK_SIZE: usize = 16 * 1024;

/// SHA-256, exposed so tests can build intermediate values without another dependency.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    crate::metainfo::sha256(data)
}

/// The merkle root of `data`, or `None` for an empty file.
///
/// `None` rather than a hash of nothing because BEP 52 says a zero-length file's tree entry
/// carries a `length` and **no** `pieces root`, so there is no root to compute.
pub fn merkle_root(data: &[u8], piece_length: usize) -> Option<[u8; 32]> {
    if data.is_empty() {
        return None;
    }
    let blocks: Vec<[u8; 32]> = data.chunks(BLOCK_SIZE).map(sha256).collect();
    let padded = pad_to_power_of_two(blocks, data.len(), piece_length);
    Some(root_of(padded))
}

/// The `pieces root` of a file, as the metainfo field wants it.
pub fn pieces_root(data: &[u8], piece_length: usize) -> Option<[u8; 32]> {
    merkle_root(data, piece_length)
}

/// The piece-layer bytes for a file: the concatenated hashes of the layer whose entries each
/// cover one piece length, with hashes that cover only padding omitted.
///
/// For a 16 KiB piece length this is simply the block hashes; for a larger piece it is the
/// block hashes folded up `log2(piece_length / BLOCK_SIZE)` levels.
pub fn piece_layer(data: &[u8], piece_length: usize) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    let leaves: Vec<[u8; 32]> = data.chunks(BLOCK_SIZE).map(sha256).collect();
    let blocks_per_piece = (piece_length / BLOCK_SIZE).max(1);

    // Fold up until each node covers one piece.
    let mut layer = leaves.clone();
    let mut width = blocks_per_piece;
    while width > 1 {
        layer = parent_layer(&layer);
        width /= 2;
    }

    // No trimming is needed: `leaves = ceil(len / BLOCK_SIZE)` and folding by
    // `blocks_per_piece` gives `ceil(leaves / blocks_per_piece)`, which equals
    // `ceil(len / piece_length)` - the piece count - for every positive input. So the folded
    // layer is already exactly one entry per piece with no padding entries, and a `truncate`
    // here would be unreachable code. Mutation testing is what showed that: removing the
    // truncate changed no behaviour, because the identity above always holds.
    let mut out = Vec::with_capacity(layer.len() * 32);
    for h in layer {
        out.extend_from_slice(&h);
    }
    out
}

/// The merkle root over a whole file set, as BEP 52 builds it for the `file tree`'s parent.
///
/// Each file contributes one leaf — its `pieces root` — and files are ordered as they appear in
/// the tree. A file with no root (zero length) contributes nothing.
pub fn roots_root(roots: &[[u8; 32]]) -> Option<[u8; 32]> {
    if roots.is_empty() {
        return None;
    }
    let mut layer = roots.to_vec();
    while layer.len() > 1 {
        if layer.len() % 2 == 1 {
            // Balance with the zero hash, exactly as the reference does.
            layer.push([0u8; 32]);
        }
        layer = parent_layer(&layer);
    }
    Some(layer[0])
}

/// Fold one layer of hashes into the next, pairing adjacent entries.
///
/// An odd-length layer is not padded here: callers decide, because the reference pads the leaf
/// layer differently for the first piece than the intermediate layers.
fn parent_layer(layer: &[[u8; 32]]) -> Vec<[u8; 32]> {
    layer
        .chunks(2)
        .map(|pair| match pair {
            [l, r] => {
                let mut buf = [0u8; 64];
                buf[..32].copy_from_slice(l);
                buf[32..].copy_from_slice(r);
                sha256(&buf)
            }
            // A lone node is combined with the zero hash, matching the reference's
            // `bytes(32)` padding.
            [only] => {
                let mut buf = [0u8; 64];
                buf[..32].copy_from_slice(only);
                sha256(&buf)
            }
            _ => unreachable!("chunks(2) yields 1 or 2"),
        })
        .collect()
}

fn root_of(mut layer: Vec<[u8; 32]>) -> [u8; 32] {
    while layer.len() > 1 {
        layer = parent_layer(&layer);
    }
    layer[0]
}

/// Pad the leaf layer to a power of two, choosing the target by the rule BEP 52's reference
/// uses.
///
/// The distinction matters: when the file fits inside the FIRST piece, the target is the next
/// power of two of the block count; otherwise it is the full piece width. A single-block file
/// therefore pads to one leaf and its root is that block's hash.
fn pad_to_power_of_two(mut leaves: Vec<[u8; 32]>, len: usize, piece_length: usize) -> Vec<[u8; 32]> {
    let blocks_per_piece = (piece_length / BLOCK_SIZE).max(1);
    let target = if len <= piece_length {
        // Fits in the first piece: next power of two of the block count.
        leaves.len().next_power_of_two()
    } else {
        // Multiple pieces: the leaf layer is padded to the piece width, then the piece layer
        // is balanced separately.
        blocks_per_piece
    };
    let target = target.max(leaves.len()).max(1);
    leaves.resize(target, [0u8; 32]);
    leaves
}

/// One file in a torrent's `file tree`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    /// Path components, already validated against traversal.
    pub path: Vec<String>,
    /// Length in bytes.
    pub length: u64,
    /// The merkle root, present for every non-empty file.
    pub pieces_root: Option<[u8; 32]>,
}

/// Why a `file tree` could not be walked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TreeError {
    /// A path element was `.`, `..`, empty, or otherwise unusable.
    BadPathElement(String),
    /// A file dictionary had sibling entries, which BEP 52 forbids.
    FileWithSiblings(String),
    /// The tree root was itself a file.
    RootIsAFile,
    /// A `length` was missing or negative.
    BadLength(String),
    /// A `pieces root` was not 32 bytes.
    BadRoot(String),
}

impl std::fmt::Display for TreeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TreeError::BadPathElement(s) => {
                write!(f, "path element {s:?} is not usable as a file name")
            }
            TreeError::FileWithSiblings(s) => {
                write!(f, "{s:?} is a file but has sibling entries")
            }
            TreeError::RootIsAFile => write!(f, "the file tree root must not be a file"),
            TreeError::BadLength(s) => write!(f, "{s:?} has a missing or negative length"),
            TreeError::BadRoot(s) => write!(f, "{s:?} has a malformed pieces root"),
        }
    }
}

impl std::error::Error for TreeError {}

/// Walk a `file tree` value into a flat list of files.
///
/// The tree nests dictionaries by path element, with a `""` key holding a file's properties.
/// Both refusals below are BEP 52 requirements, not choices: a file entry may not have sibling
/// entries, and the root may not itself be a file.
pub fn walk_file_tree(tree: &Value) -> Result<Vec<FileEntry>, TreeError> {
    let pairs = match tree {
        Value::Dict(p) => p,
        // A non-dict file tree is malformed, but the useful error is the root-is-a-file one
        // only when it really is; otherwise say the shape is wrong.
        _ => return Err(TreeError::BadLength("file tree".into())),
    };

    // "The file tree root dictionary itself must not be a file."
    if pairs.iter().any(|(k, v)| {
        k.is_empty() && matches!(v, Value::Dict(d) if d.iter().any(|(k2, _)| k2.as_slice() == b"length"))
    }) {
        return Err(TreeError::RootIsAFile);
    }

    let mut out = Vec::new();
    for (name, node) in pairs {
        let name = std::str::from_utf8(name)
            .map_err(|_| TreeError::BadPathElement(String::from_utf8_lossy(name).into_owned()))?
            .to_string();
        check_path_element(&name)?;
        walk_node(node, vec![name], &mut out)?;
    }
    Ok(out)
}

fn check_path_element(name: &str) -> Result<(), TreeError> {
    // BEP 52: '.' and '..' "must be sanitized since they could lead to directory traversal
    // attacks and conflicting path descriptions". Refusing is the strict reading; a writer
    // could sanitise instead, but a reader that silently renames is harder to reason about.
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(TreeError::BadPathElement(name.to_string()));
    }
    Ok(())
}

fn walk_node(node: &Value, path: Vec<String>, out: &mut Vec<FileEntry>) -> Result<(), TreeError> {
    let pairs = match node {
        Value::Dict(p) => p,
        _ => return Err(TreeError::BadLength(format!("{path:?}"))),
    };

    // A `""` child with a `length` makes THIS node a file.
    if let Some((_, props)) = pairs.iter().find(|(k, _)| k.is_empty()) {
        let pprops = match props {
            Value::Dict(p) => p,
            _ => return Err(TreeError::BadLength(path.join("/"))),
        };
        let length = match pprops.iter().find(|(k, _)| k.as_slice() == b"length") {
            Some((_, Value::Int(n))) if *n >= 0 => *n as u64,
            _ => return Err(TreeError::BadLength(path.join("/"))),
        };
        let pieces_root = match pprops.iter().find(|(k, _)| k.as_slice() == b"pieces root") {
            Some((_, Value::Bytes(b))) if b.len() == 32 => {
                let mut r = [0u8; 32];
                r.copy_from_slice(b);
                Some(r)
            }
            Some(_) => return Err(TreeError::BadRoot(path.join("/"))),
            None => None,
        };

        // "Presence of this field indicates that the dictionary describes a file, not a
        // directory. Which means it must not have any sibling entries."
        if pairs.len() > 1 {
            return Err(TreeError::FileWithSiblings(path.join("/")));
        }

        out.push(FileEntry {
            path,
            length,
            pieces_root,
        });
        return Ok(());
    }

    // Otherwise it is a directory: every child is a path element or the properties dict.
    for (name, child) in pairs {
        if name.is_empty() {
            continue;
        }
        let name = std::str::from_utf8(name)
            .map_err(|_| TreeError::BadPathElement(String::from_utf8_lossy(name).into_owned()))?
            .to_string();
        check_path_element(&name)?;
        let mut sub = path.clone();
        sub.push(name);
        walk_node(child, sub, out)?;
    }
    Ok(())
}
