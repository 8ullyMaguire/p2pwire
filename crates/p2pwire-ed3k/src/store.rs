//! §10.8's keyword load: the rules a storing node applies when it decides `STORED`, `FULL`,
//! `REJECTED` or `DECLINED` for a keyword or note record.
//!
//! The three-rule place-taking ladder is the heart of it, and each rule is distinguishable
//! only with the right history:
//!
//! 1. "Record of an already-kept publisher replaces that publisher's record, whatever site."
//! 2. "Else a record from a site holding a place replaces that site's record (the least fresh,
//!    should a renewal have left two of one site)."
//! 3. "Record from another site is added while fewer than 3 kept; else replaces the least fresh."
//!
//! and "`Store` with `signer` never replaces another publisher's record of another site: where
//! rule 3 would give it such a place → `REJECTED` (not `FULL`: target not full)".
//!
//! **Freshness is not `expires`**: "Freshness = time the node last stored it, renewal
//! included; `expires` (publisher-chosen) doesn't count." A publisher therefore cannot keep a
//! place by signing a long expiry.

use crate::kadmsg::StoreResult;

/// §10.8: a keyword target holds at most this many files — "the level size".
pub const LEVEL_SIZE: usize = 100_000;
/// §10.8: at most 3 records kept per file, the freshest of different publishers.
pub const MAX_PER_FILE: usize = 3;
/// §10.8: a file target keeps at most 64 notes.
pub const MAX_NOTES: usize = 64;
/// §10.8: at most 4 notes from one publisher **host address**.
pub const MAX_NOTES_PER_HOST: usize = 4;
/// §10.8: at most 8 notes from one publisher **site**.
pub const MAX_NOTES_PER_SITE: usize = 8;
/// §10.8: a file target holds at most 10,000 `SOURCE` records.
pub const MAX_SOURCES: usize = 10_000;
/// §10.8: at most 1,000 files under one keyword target from one publisher key.
pub const MAX_FILES_PER_KEY: usize = 1_000;
/// §10.8: at most 2,000 files under one keyword target from one publisher site.
pub const MAX_FILES_PER_SITE: usize = 2_000;

/// One record a target keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    /// The publisher's node ID (§10.7: `H("ed3k v1 node id", key)[0..16)`).
    pub publisher: [u8; 16],
    /// Site of the address of the `Store` that last stored it, renewal included (§10.8).
    pub site: u64,
    /// Publisher host address, needed only for §10.8's note limits.
    pub host: u64,
    /// "time the node last stored it, renewal included".
    pub stored_at: u64,
    /// The file this record is about, so the target can count distinct files.
    pub file: [u8; 32],
}

/// Why a store was refused, before it becomes a [`StoreResult`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Target has no room: the level size, or the note or source cap.
    Full,
    /// A per-address or per-publisher limit, or §10.8's `signer` rule.
    Rejected,
}

impl Refusal {
    /// §10.8: "`FULL` = target has no room. Record over a per-address or per-publisher limit →
    /// `REJECTED`: says nothing about the target, doesn't set `spill`".
    pub fn to_result(self) -> StoreResult {
        match self {
            Refusal::Full => StoreResult::Full,
            Refusal::Rejected => StoreResult::Rejected,
        }
    }
}

/// §10.8's ordering of two kept records: the least fresh is the one "stored longest ago; of
/// two stored in the same second, the one with lower publisher key as bytes".
pub fn least_fresh(kept: &[Kept]) -> Option<usize> {
    kept.iter()
        .enumerate()
        .min_by(|(_, a), (_, b)| {
            a.stored_at
                .cmp(&b.stored_at)
                .then(a.publisher.cmp(&b.publisher))
        })
        .map(|(i, _)| i)
}

/// A keyword target's per-file records (§10.8's storing-node rules).
#[derive(Debug, Clone, Default)]
pub struct KeywordTarget {
    kept: Vec<Kept>,
}

impl KeywordTarget {
    /// The records this target keeps, in insertion order.
    pub fn kept(&self) -> &[Kept] {
        &self.kept
    }

    /// Records kept for one file.
    pub fn kept_for(&self, file: &[u8; 32]) -> Vec<&Kept> {
        self.kept.iter().filter(|k| &k.file == file).collect()
    }

    /// How many distinct files the target holds — §10.8's level size counts "files", and
    /// "Several publishers' records for one file count once."
    pub fn files(&self) -> usize {
        let mut seen: Vec<[u8; 32]> = Vec::new();
        for k in &self.kept {
            if !seen.contains(&k.file) {
                seen.push(k.file);
            }
        }
        seen.len()
    }

    /// §10.8's place-taking ladder for one arriving record.
    ///
    /// `signer` is true for a `Store` that carried `Signed.signer` — "the sending node's
    /// address, not publisher's" — which rule 3 must not admit.
    pub fn store(
        &mut self,
        incoming: Kept,
        signer: bool,
        now: u64,
    ) -> Result<StoreResult, Refusal> {
        // The level size, on distinct files: a record for a file already held does not add one.
        let is_new_file = !self.kept.iter().any(|k| k.file == incoming.file);
        if is_new_file && self.files() >= LEVEL_SIZE {
            return Err(Refusal::Full);
        }
        // Per-publisher and per-site file counts (§10.8's last storing-node bullet).
        if is_new_file {
            let by_key = distinct_files_of_publisher(&self.kept, Some(incoming.publisher), None);
            let by_site = distinct_files_of_publisher(&self.kept, None, Some(incoming.site));
            if by_key >= MAX_FILES_PER_KEY || by_site >= MAX_FILES_PER_SITE {
                return Err(Refusal::Rejected);
            }
        }

        // Rule 1: an already-kept publisher replaces its own record, whatever site.
        if let Some(i) = self
            .kept
            .iter()
            .position(|k| k.file == incoming.file && k.publisher == incoming.publisher)
        {
            self.kept[i] = Kept {
                stored_at: now,
                ..incoming
            };
            return Ok(StoreResult::Stored);
        }

        // Rule 2: a record from a site holding a place replaces that site's record — "the
        // least fresh, should a renewal have left two of one site".
        let same_site: Vec<usize> = self
            .kept
            .iter()
            .enumerate()
            .filter(|(_, k)| k.file == incoming.file && k.site == incoming.site)
            .map(|(i, _)| i)
            .collect();
        if !same_site.is_empty() {
            let locals: Vec<Kept> = same_site.iter().map(|i| self.kept[*i].clone()).collect();
            let victim = least_fresh(&locals).expect("one record at least");
            let i = same_site[victim];
            self.kept[i] = Kept {
                stored_at: now,
                ..incoming
            };
            return Ok(StoreResult::Stored);
        }

        // Rule 3: another site is added while fewer than 3 kept; else it replaces the least
        // fresh. A `Store` with `signer` may not take such a place.
        let here: Vec<usize> = self
            .kept
            .iter()
            .enumerate()
            .filter(|(_, k)| k.file == incoming.file)
            .map(|(i, _)| i)
            .collect();
        if here.len() < MAX_PER_FILE {
            self.kept.push(Kept {
                stored_at: now,
                ..incoming
            });
            return Ok(StoreResult::Stored);
        }
        if signer {
            // §10.8: "where rule 3 would give it such a place → `REJECTED` (not `FULL`)".
            return Err(Refusal::Rejected);
        }
        let locals: Vec<Kept> = here.iter().map(|i| self.kept[*i].clone()).collect();
        let victim = least_fresh(&locals).expect("three kept records");
        self.kept[here[victim]] = Kept {
            stored_at: now,
            ..incoming
        };
        Ok(StoreResult::Stored)
    }
}

/// Distinct files kept with a given publisher key and/or site.
fn distinct_files_of_publisher(
    kept: &[Kept],
    publisher: Option<[u8; 16]>,
    site: Option<u64>,
) -> usize {
    let mut files: Vec<[u8; 32]> = Vec::new();
    for k in kept {
        let matches = match (publisher, site) {
            (Some(p), _) => k.publisher == p,
            (None, Some(s)) => k.site == s,
            (None, None) => true,
        };
        if matches && !files.contains(&k.file) {
            files.push(k.file);
        }
    }
    files.len()
}

/// A file target's notes (§10.8: 64 total, 4 per publisher host, 8 per publisher site).
#[derive(Debug, Clone, Default)]
pub struct NoteTarget {
    notes: Vec<Kept>,
}

impl NoteTarget {
    /// How many notes the target holds.
    pub fn len(&self) -> usize {
        self.notes.len()
    }

    /// Whether it holds none.
    pub fn is_empty(&self) -> bool {
        self.notes.is_empty()
    }

    /// Store one note, applying §10.8's three limits.
    ///
    /// "File target keeps at most 64 notes; note of a further publisher → `FULL`, held one
    /// renewed. At most 4 of them come from one publisher host address and 8 from one
    /// publisher site; a further one from there → `REJECTED`."
    pub fn store(&mut self, incoming: Kept, now: u64) -> Result<StoreResult, Refusal> {
        // A renewal of a held publisher takes its place and is never a new note.
        if let Some(i) = self
            .notes
            .iter()
            .position(|n| n.publisher == incoming.publisher)
        {
            self.notes[i] = Kept {
                stored_at: now,
                ..incoming
            };
            return Ok(StoreResult::Stored);
        }
        // From here it is a *further* publisher, so the per-host and per-site limits bind.
        let same_host = self
            .notes
            .iter()
            .filter(|n| n.host == incoming.host)
            .count();
        if same_host >= MAX_NOTES_PER_HOST {
            return Err(Refusal::Rejected);
        }
        let same_site = self
            .notes
            .iter()
            .filter(|n| n.site == incoming.site)
            .count();
        if same_site >= MAX_NOTES_PER_SITE {
            return Err(Refusal::Rejected);
        }
        if self.notes.len() >= MAX_NOTES {
            return Err(Refusal::Full);
        }
        self.notes.push(Kept {
            stored_at: now,
            ..incoming
        });
        Ok(StoreResult::Stored)
    }
}

/// A file target's `SOURCE` records (§10.8: at most 10,000, "record of a further node →
/// `FULL`, held one renewed").
#[derive(Debug, Clone, Default)]
pub struct SourceTarget {
    records: Vec<Kept>,
}

impl SourceTarget {
    /// How many source records the target holds.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether it holds none.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Store one `SOURCE` record.
    ///
    /// "A `LIVE` or `SUB` target holds as many of its kind, same rule", so the same arithmetic
    /// serves all three.
    pub fn store(&mut self, incoming: Kept, now: u64) -> Result<StoreResult, Refusal> {
        if let Some(i) = self
            .records
            .iter()
            .position(|r| r.publisher == incoming.publisher)
        {
            self.records[i] = Kept {
                stored_at: now,
                ..incoming
            };
            return Ok(StoreResult::Stored);
        }
        if self.records.len() >= MAX_SOURCES {
            return Err(Refusal::Full);
        }
        self.records.push(Kept {
            stored_at: now,
            ..incoming
        });
        Ok(StoreResult::Stored)
    }
}

/// §10.8's `load`: "0..100: files held under this target, in percent of the level size".
///
/// §10.3 gives `load` the same meaning for every kind; a publisher uses it to decide whether
/// to publish elsewhere.
pub fn load_percent(files: usize) -> u32 {
    if LEVEL_SIZE == 0 {
        return 0;
    }
    let pct = files.saturating_mul(100) / LEVEL_SIZE;
    pct.min(100) as u32
}
