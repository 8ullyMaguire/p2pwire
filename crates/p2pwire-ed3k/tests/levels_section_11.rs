//! §11's keyword-level memory: where a level is kept, and the two ways it is forgotten.

use p2pwire_ed3k::levels::Levels;

const NODE_A: [u8; 16] = [0xa1; 16];
const NODE_B: [u8; 16] = [0xb2; 16];
const FILE: [u8; 32] = [0xf1; 32];

#[test]
fn a_level_belongs_to_a_pair_at_a_node() {
    let mut l = Levels::new();
    l.set_node(NODE_A);
    assert_eq!(l.level(&FILE, b"cats"), 0, "nothing recorded yet");
    l.set_level(&FILE, b"cats", 2);
    assert_eq!(l.level(&FILE, b"cats"), 2);
    // The pair is (file, keyword): neither half alone carries it.
    assert_eq!(l.level(&FILE, b"dogs"), 0, "another keyword");
    assert_eq!(l.level(&[0x00; 32], b"cats"), 0, "another file");
}

#[test]
fn a_level_at_no_node_is_zero_and_cannot_be_recorded() {
    // "Level remembered per (file, keyword) = that of the index node in use" — with no node in use
    // there is no level, and a write must not create one.
    let mut l = Levels::new();
    assert_eq!(l.node(), None);
    l.set_level(&FILE, b"cats", 3);
    assert_eq!(l.level(&FILE, b"cats"), 0, "no node, no level");
    assert_eq!(l.kad_answer(&FILE, b"cats"), 0);
}

#[test]
fn moving_to_another_index_node_restarts_at_level_zero() {
    // "moving to another index node restarts at level 0".
    let mut l = Levels::new();
    l.set_node(NODE_A);
    l.set_level(&FILE, b"cats", 4);
    assert_eq!(l.level(&FILE, b"cats"), 4);

    l.set_node(NODE_B);
    assert_eq!(l.node(), Some(NODE_B));
    assert_eq!(l.level(&FILE, b"cats"), 0, "the level did not travel");
    // And it starts fresh at the new node, independently.
    l.set_level(&FILE, b"cats", 1);
    assert_eq!(l.level(&FILE, b"cats"), 1);
}

#[test]
fn re_selecting_the_same_node_is_not_a_move() {
    // A redial of the same node is not "another index node"; forgetting the levels there would
    // send every following publish back to level 0 for no reason.
    let mut l = Levels::new();
    l.set_node(NODE_A);
    l.set_level(&FILE, b"cats", 5);
    l.set_node(NODE_A);
    assert_eq!(l.level(&FILE, b"cats"), 5, "same node, level kept");
}

#[test]
fn a_kad_answer_never_moves_the_level() {
    // "Kad answers never move it" — Kad has no levels until the network upgrade (§10.8), so its
    // answer is not a level at all.
    let mut l = Levels::new();
    l.set_node(NODE_A);
    l.set_level(&FILE, b"cats", 2);
    assert_eq!(l.kad_answer(&FILE, b"cats"), 2, "reported unchanged");
    assert_eq!(l.level(&FILE, b"cats"), 2, "and still unchanged");
    // Even for a pair that was never recorded.
    assert_eq!(l.kad_answer(&FILE, b"dogs"), 0);
    assert_eq!(l.level(&FILE, b"dogs"), 0);
}

#[test]
fn full_moves_down_and_spill_is_followed_to_the_named_level() {
    // §11: "moves down on FULL, follows spill". Down is one level at a time; a spill lands where
    // the node says, which may be further than one.
    let mut l = Levels::new();
    l.set_node(NODE_A);
    assert_eq!(l.moved_down(&FILE, b"cats"), 1);
    assert_eq!(l.moved_down(&FILE, b"cats"), 2);
    assert_eq!(l.followed_spill(&FILE, b"cats", 7), 7);
    assert_eq!(l.level(&FILE, b"cats"), 7);
    assert_eq!(l.moved_down(&FILE, b"cats"), 8);
}

#[test]
fn the_two_pairs_track_separately_at_one_node() {
    // Parallel keywords of one file, and one keyword across files, are four independent levels.
    let mut l = Levels::new();
    l.set_node(NODE_A);
    l.set_level(&FILE, b"cats", 3);
    l.set_level(&FILE, b"dogs", 5);
    let other = [0x22u8; 32];
    l.set_level(&other, b"cats", 7);
    assert_eq!(l.level(&FILE, b"cats"), 3);
    assert_eq!(l.level(&FILE, b"dogs"), 5);
    assert_eq!(l.level(&other, b"cats"), 7);
    l.moved_down(&FILE, b"cats");
    assert_eq!(l.level(&FILE, b"cats"), 4);
    assert_eq!(l.level(&FILE, b"dogs"), 5, "the neighbour did not move");
}
