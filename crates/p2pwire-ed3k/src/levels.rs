//! §11's **keyword levels** as far as the spec itself fixes them:
//!
//! > **Keyword levels.** Part of version 1 at an index node, no capability bit. ... Client
//! > publishing/searching there follows that document's §3 and §4 by that node's answers: moves
//! > down on `FULL`, follows `spill`. Each level is its own target there. Level remembered per
//! > (file, keyword) = that of the index node in use; Kad answers never move it; moving to another
//! > index node restarts at level 0.
//!
//! [`extensions/keyword-load.md`] is not on disk, so the *ranking* rules of its §2 and the
//! `FULL`/`spill` transitions of §3–§4 are **not** implemented here and nothing in this module
//! claims them. What is implemented is the memory: three sentences that decide where a level is
//! kept and when it is forgotten.
//!
//! The three sentences, kept apart because they fail differently:
//!
//! * the level belongs to an **(file, keyword) pair at a node** — not to the file, not to the
//!   keyword, and not to the client;
//! * a **Kad** answer never moves it — Kad has no levels until the network upgrade (§10.8), so an
//!   answer from Kad must not be read as a level at all;
//! * **another index node** restarts it at level 0 — the level is the node's, not the pair's, so
//!   moving does not carry it across.

use std::collections::HashMap;

/// The level a pair sits at, per index node.
#[derive(Debug, Default, Clone)]
pub struct Levels {
    /// The index node these levels belong to.
    node: Option<[u8; 16]>,
    /// `(file root, keyword)` → level, for [`Levels::node`] only.
    at: HashMap<(Vec<u8>, Vec<u8>), u32>,
}

impl Levels {
    /// A memory attached to no node: every level reads 0 and nothing is remembered until a node is
    /// set.
    pub fn new() -> Levels {
        Levels::default()
    }

    /// The node the levels currently belong to.
    pub fn node(&self) -> Option<[u8; 16]> {
        self.node
    }

    /// Move to `node`, forgetting everything remembered at the previous one.
    ///
    /// "moving to another index node restarts at level 0" — so a change of node clears the map.
    /// Re-selecting the **same** node changes nothing: a redial is not a move.
    pub fn set_node(&mut self, node: [u8; 16]) {
        if self.node != Some(node) {
            self.at.clear();
            self.node = Some(node);
        }
    }

    /// The level of `(file, keyword)` at the current node; 0 when nothing was recorded.
    pub fn level(&self, file: &[u8], keyword: &[u8]) -> u32 {
        if self.node.is_none() {
            return 0;
        }
        match self.at.get(&(file.to_vec(), keyword.to_vec())) {
            Some(v) => *v,
            None => 0,
        }
    }

    /// Record `level` for `(file, keyword)` at the current node.
    ///
    /// With no node set this does nothing: a level with no node would be the client's, which the
    /// spec never gives it.
    pub fn set_level(&mut self, file: &[u8], keyword: &[u8], level: u32) {
        if self.node.is_none() {
            return;
        }
        self.at.insert((file.to_vec(), keyword.to_vec()), level);
    }

    /// A `FULL` answer moves the pair down, and a `spill` is followed — the two transitions §11
    /// names, with the arithmetic those words fix: down is `+ 1`, and following a spill lands on
    /// the level the answer names.
    ///
    /// The ranking *policy* behind those answers is the extension's, not this module's.
    pub fn moved_down(&mut self, file: &[u8], keyword: &[u8]) -> u32 {
        let next = self.level(file, keyword) + 1;
        self.set_level(file, keyword, next);
        next
    }

    /// Follow a `spill` into `level`: "Each level is its own target there", so the pair now sits
    /// where the node said.
    pub fn followed_spill(&mut self, file: &[u8], keyword: &[u8], level: u32) -> u32 {
        self.set_level(file, keyword, level);
        self.level(file, keyword)
    }

    /// A Kad answer: it "never move[s] it", so this reports the level **unchanged**.
    ///
    /// It takes `&self` on purpose — a Kad answer has no way to write here, and a caller has an
    /// explicit place to put one instead of a comment where a `set_level` could be added later.
    pub fn kad_answer(&self, file: &[u8], keyword: &[u8]) -> u32 {
        self.level(file, keyword)
    }
}
