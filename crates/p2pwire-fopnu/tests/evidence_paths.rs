//! Every path a doc comment cites must resolve, or be declared private on purpose.
//!
//! This crate's evidence is unusual: the real captures are **not published** because they carry
//! other people's addresses, file names and user names, and redacted copies live in `fixtures/`.
//! That is a deliberate split, and it makes a silent failure easy — a doc comment can name a file
//! that was never committed, and nothing complains. This test makes it complain.
//!
//! Rule: a backticked path starting with `captures/`, `evidence/`, `tools/` or `fixtures/` must
//! either exist under the crate root, or appear in [`PRIVATE`] with the reason it does not.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Paths cited on purpose that are **not** in the repository, with the reason.
///
/// The unredacted captures carry other people's addresses, file names and user names, so they
/// stay private; `fixtures/` holds the redacted copies the tests actually read. Listing them
/// here is the point: a path that is absent **and** undeclared is a broken citation, while an
/// absent path declared here with a reason is provenance.
const PRIVATE: &[(&str, &str)] = &[
    ("captures/kdf-1.jsonl", "unredacted: redacted copy in fixtures/kdf-1.jsonl"),
    ("captures/repro-1.jsonl", "unredacted: redacted copy in fixtures/spawn-prove.jsonl"),
    ("captures/corpus-*.jsonl", "unredacted: a glob over the private corpus"),
    ("captures/frame-3.jsonl", "unredacted"),
    ("captures/search-frozen.jsonl", "unredacted"),
    ("captures/search-net.jsonl", "unredacted"),
    ("captures/download-net.jsonl", "unredacted"),
    ("captures/spawn-prove.jsonl", "unredacted: redacted copy is fixtures/spawn-prove.jsonl"),
];

fn cited_paths(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in src.lines() {
        let mut rest = line;
        while let Some(open) = rest.find('`') {
            let after = &rest[open + 1..];
            let Some(close) = after.find('`') else { break };
            let tick = &after[..close];
            if ["captures/", "evidence/", "tools/", "fixtures/"]
                .iter()
                .any(|p| tick.starts_with(p))
            {
                // Trim a trailing description: `captures/x.jsonl` is the whole token, but
                // `captures/x.jsonl` (480 rows) keeps only the path-shaped prefix.
                let path: String = tick
                    .chars()
                    .take_while(|c| !c.is_whitespace() && *c != '(' && *c != ',')
                    .collect();
                out.push(path);
            }
            rest = &after[close + 1..];
        }
    }
    out
}

fn all_sources() -> BTreeMap<PathBuf, String> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut map = BTreeMap::new();
    for sub in ["src", "tests"] {
        let dir = root.join(sub);
        for entry in std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
            let p = entry.expect("entry").path();
            // Skip this file: its own doc names the prefixes it looks for, which would read
            // as citations of a bare directory.
            if p.file_name().and_then(|n| n.to_str()) == Some("evidence_paths.rs") {
                continue;
            }
            if p.extension().and_then(|e| e.to_str()) == Some("rs") {
                let text = std::fs::read_to_string(&p).expect("read");
                map.insert(p, text);
            }
        }
    }
    map
}

#[test]
fn every_cited_path_either_exists_or_is_declared_private() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut missing: Vec<String> = Vec::new();
    let mut declared = 0usize;
    for (file, text) in all_sources() {
        for path in cited_paths(&text) {
            let exists = root.join(&path).exists();
            let is_private = PRIVATE.iter().any(|(p, _)| *p == path);
            if !exists && !is_private {
                missing.push(format!("{}: {}", file.file_name().unwrap().to_string_lossy(), path));
            }
            if is_private {
                declared += 1;
            }
        }
    }
    assert!(missing.is_empty(), "cited but absent and not declared private:\n  {}", missing.join("\n  "));
    // Sanity: the scanner must actually see citations, or this test passes on an empty set.
    let total: usize = all_sources().values().map(|t| cited_paths(t).len()).sum();
    assert!(total >= 5, "the scanner found only {total} citations; it is not reading the docs");
    // Every declaration must still be cited: a stale entry would let a broken citation hide.
    let cited: std::collections::BTreeSet<String> =
        all_sources().values().flat_map(|t| cited_paths(t)).collect();
    for (p, _) in PRIVATE {
        assert!(cited.contains(*p), "{p} is declared private but nothing cites it");
    }
    assert!(declared > 0, "the private captures are cited");
}

#[test]
fn the_published_fixtures_are_the_ones_the_tests_read() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for name in ["kdf-1.jsonl", "search-frames.jsonl", "search-responses.jsonl", "spawn-prove.jsonl"] {
        let p = root.join("fixtures").join(name);
        assert!(p.exists(), "{} is missing", p.display());
    }
    let _ = Path::new("");
}
