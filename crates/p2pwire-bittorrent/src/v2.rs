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
	let blocks_per_piece = (piece_length / BLOCK_SIZE).max(1);
	let layer = piece_layer(data, piece_length);
	let mut roots: Vec<[u8; 32]> = layer
		.chunks_exact(32)
		.map(|c| {
			let mut out = [0u8; 32];
			out.copy_from_slice(c);
			out
		})
		.collect();

	// A file inside one piece: its root *is* the single layer entry.
	if data.len() <= piece_length {
		return roots.first().copied();
	}

	// Otherwise the root is over the piece layer, balanced with the root of an all-zero piece -
	// not with a zero hash, which is a different value. This is the reference generator's
	// `pad_piece_hash`, and getting it wrong is invisible on files that fill whole pieces.
	let pad = root_of(vec![[0u8; 32]; blocks_per_piece]);
	let target = roots.len().next_power_of_two();
	roots.resize(target, pad);
	Some(root_of(roots))
}

/// The `pieces root` of a file, as the metainfo field wants it.
pub fn pieces_root(data: &[u8], piece_length: usize) -> Option<[u8; 32]> {
	merkle_root(data, piece_length)
}

/// The root of one piece: its blocks, zero-padded with the zero hash to a **full piece**.
///
/// BEP 52 pads a short piece to the piece width, because the piece's node in the file tree sits
/// at the piece depth and a tree with fewer levels would put it somewhere else. The one
/// exception is a file smaller than a piece, which pads to the next power of two of its blocks
/// instead - handled by the caller, because it is the only case where `data.len()` is small.
/// Public because it is the definition of a piece's identity: a downloader that has the bytes of
/// a piece and the torrent's `piece length` must be able to compute exactly this, and it must not
/// be a second copy of the rule. Note what is padded: the *leaf hashes*, with the zero hash —
/// padding the piece's bytes with zeros and hashing them produces sha256(0 * 16 KiB), which is a
/// different value and a real mistake to make.
pub fn piece_root(piece: &[u8], piece_length: usize) -> [u8; 32] {
	let blocks_per_piece = (piece_length / BLOCK_SIZE).max(1);
	let mut leaves: Vec<[u8; 32]> = piece.chunks(BLOCK_SIZE).map(sha256).collect();
	leaves.resize(blocks_per_piece, [0u8; 32]);
	root_of(leaves)
}

/// The piece-layer bytes for a file: one root per piece, concatenated.
///
/// For a 16 KiB piece length this is the block hashes; for a larger piece it is the block hashes
/// folded up to one node per piece. A file smaller than one piece has a single root here, which
/// is also its `pieces root`; the `piece layers` *field* is not written for such a file (BEP 52
/// omits files not larger than the piece size), but the value is well defined and used above.
pub fn piece_layer(data: &[u8], piece_length: usize) -> Vec<u8> {
	if data.is_empty() {
		return Vec::new();
	}
	if data.len() <= piece_length {
		// The reference's first branch: pad the block hashes to the next power of two.
		let mut leaves: Vec<[u8; 32]> = data.chunks(BLOCK_SIZE).map(sha256).collect();
		let target = leaves.len().next_power_of_two();
		leaves.resize(target, [0u8; 32]);
		return root_of(leaves).to_vec();
	}

	let mut out = Vec::with_capacity((data.len() / piece_length + 1) * 32);
	for piece in data.chunks(piece_length) {
		out.extend_from_slice(&piece_root(piece, piece_length));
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
