//! A doc comment that cites a file the repository does not contain is a broken claim.
//!
//! Every crate here backs a statement with an artefact: a vector file, a capture, a spec section.
//! When the citation rots — a path renamed, a capture that stayed private, a file that was only
//! ever on one machine — the claim still reads as proven while a reader who follows it lands
//! nowhere. `p2pwire-fopnu` had exactly this: `src/lib.rs` named two tools that never existed in
//! the repository at all.
//!
//! This test walks every crate's `src/` and `tests/` and requires each backticked path under
//! `captures/`, `evidence/`, `tools/`, `fixtures/`, `tests/fixtures/` or `docs/` to be **either**
//! present on disk **or** declared in [`PRIVATE`] with a reason a reader can act on.
//!
//! Scope, stated so it is not mistaken for more: this covers citations in **prose**. A path in
//! `include_str!` is already checked by the compiler, and a path built at runtime from `join` is
//! not seen here at all. What this catches is the citation a human wrote to justify a claim.
//!
//! The allowlist only shrinks: a declared path that is no longer cited fails, so a stale entry
//! cannot quietly make room for a new broken one.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Paths cited on purpose that are not in the repository, with the reason.
///
/// Keyed by crate directory name. These are unredacted captures: they carry other people's
/// addresses, file names and user names, so they stay private and the redacted copies in each
/// crate's `fixtures/` are what the tests actually read.
const PRIVATE: &[(&str, &str, &str)] = &[
    ("p2pwire-fopnu", "captures/kdf-1.jsonl", "unredacted: redacted copy is fixtures/kdf-1.jsonl"),
    ("p2pwire-fopnu", "captures/repro-1.jsonl", "unredacted: redacted copy is fixtures/spawn-prove.jsonl"),
    ("p2pwire-fopnu", "captures/corpus-*.jsonl", "unredacted: a glob over the private corpus"),
    ("p2pwire-fopnu", "captures/frame-3.jsonl", "unredacted"),
    ("p2pwire-fopnu", "captures/search-frozen.jsonl", "unredacted"),
    ("p2pwire-fopnu", "captures/search-net.jsonl", "unredacted"),
    ("p2pwire-fopnu", "captures/download-net.jsonl", "unredacted"),
    ("p2pwire-fopnu", "captures/spawn-prove.jsonl", "unredacted: redacted copy is fixtures/spawn-prove.jsonl"),
];

/// Roots a citation may start with. A path outside these is prose, not an artefact.
const ROOTS: &[&str] = &[
    "captures/",
    "evidence/",
    "tools/",
    "fixtures/",
    "docs/",
    "tests/fixtures/",
];

fn cited_paths(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut rest = line;
        while let Some(open) = rest.find('`') {
            let after = &rest[open + 1..];
            let Some(close) = after.find('`') else { break };
            let tick = &after[..close];
            if ROOTS.iter().any(|p| tick.starts_with(p)) {
                let path: String = tick
                    .chars()
                    .take_while(|c| !c.is_whitespace() && *c != '(' && *c != ',')
                    .collect();
                // A bare root is prose ("under `docs/`"), not a citation.
                if path.len() > 6 && path.contains('.') {
                    out.push(path);
                }
            }
            rest = &after[close + 1..];
        }
    }
    out
}

fn crate_dirs(root: &Path) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(root.join("crates"))
        .expect("crates/")
        .filter_map(|e| {
            let p = e.ok()?.path();
            p.is_dir().then_some(p)
        })
        .collect();
    dirs.sort();
    dirs
}

fn sources(dir: &Path) -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    for sub in ["src", "tests"] {
        let d = dir.join(sub);
        let Ok(entries) = std::fs::read_dir(&d) else { continue };
        for e in entries.flatten() {
            let p = e.path();
            // Skip this file: its own doc cites a broken path as the example of one.
            if p.file_name().and_then(|n| n.to_str()) == Some("cited_paths.rs") {
                continue;
            }
            if p.extension().and_then(|x| x.to_str()) == Some("rs") {
                out.push((p.clone(), std::fs::read_to_string(&p).unwrap_or_default()));
            }
        }
    }
    out
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf()
}

#[test]
fn every_cited_artefact_either_exists_or_is_declared_private() {
    let root = workspace_root();
    let mut missing: Vec<String> = Vec::new();
    let mut cited_all: BTreeSet<(String, String)> = BTreeSet::new();
    let mut checked = 0usize;

    for dir in crate_dirs(&root) {
        let name = dir.file_name().unwrap().to_string_lossy().to_string();
        for (file, text) in sources(&dir) {
            for path in cited_paths(&text) {
                checked += 1;
                cited_all.insert((name.clone(), path.clone()));
                // A citation may be relative to the crate or to the workspace root.
                let here = dir.join(&path).exists();
                let above = root.join(&path).exists();
                let declared = PRIVATE.iter().any(|(c, p, _)| *c == name && *p == path);
                if !here && !above && !declared {
                    missing.push(format!(
                        "{}/{file}: {path}",
                        name,
                        file = file.file_name().unwrap().to_string_lossy()
                    ));
                }
            }
        }
    }

    assert!(
        missing.is_empty(),
        "{} of {checked} citations resolve to nothing and are not declared:\n  {}",
        missing.len(),
        missing.join("\n  ")
    );
    assert!(checked > 20, "only {checked} citations found; the scanner is not reading the crates");
    for (c, p, _) in PRIVATE {
        assert!(
            cited_all.contains(&(c.to_string(), p.to_string())),
            "{c}: {p} is declared private but nothing cites it"
        );
    }
}

#[test]
fn the_scanner_reads_more_than_one_crate() {
    // Guards against the scanner silently reading one crate and passing.
    let root = workspace_root();
    let mut with_citations = 0;
    for dir in crate_dirs(&root) {
        let n: usize = sources(&dir).iter().map(|(_, t)| cited_paths(t).len()).sum();
        if n > 0 {
            with_citations += 1;
        }
    }
    assert!(with_citations >= 2, "only {with_citations} crates cite artefacts in prose");
}
