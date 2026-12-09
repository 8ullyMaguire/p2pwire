//! §10.4's walk: α, the two-part stop rule, M's distinct-node counting, the minimum walk, the
//! 5 s query timeout and the 60 s ceiling.

use p2pwire_ed3k::addr::Addr;
use p2pwire_ed3k::lookup::{
    distance, Cand, Lookup, Op, State, ALPHA, LOOKUP_MAX_MS, M_SEARCH, M_STORE, QUERY_TIMEOUT_MS,
    R_SEARCH, R_STORE,
};

/// Node IDs are chosen so that the SHORT ones sort first: a node ID like `0x00…0n` is far from
/// a target of zero, so instead IDs are built as `target XOR (1 << k)`, giving distance 2^k.
fn near(k: u32) -> [u8; 16] {
    let mut id = [0u8; 16];
    let v = 1u128 << k;
    id.copy_from_slice(&v.to_be_bytes());
    id
}

/// A second address for the same node: the other family.
fn v6_of(k: u8) -> Addr {
    let mut a = [0u8; 16];
    a[0] = 0x20;
    a[1] = 0x01;
    a[15] = k;
    Addr::V6(a)
}

fn seed(k: u32) -> Cand {
    Cand::seed(near(k), Addr::V4([10, 0, 0, k as u8]), 1)
}

fn returned(k: u32) -> Cand {
    Cand::returned(near(k), Addr::V4([10, 0, 1, k as u8]), 1)
}

/// `n` seeds at increasing distance (`1 << 0` is the closest possible non-target).
fn seeds(n: usize) -> Vec<Cand> {
    (0..n as u32).map(seed).collect()
}

fn ids(cs: &[&Cand]) -> Vec<[u8; 16]> {
    cs.iter().map(|c| c.node_id).collect()
}

#[test]
fn the_constants_are_the_specs() {
    assert_eq!(ALPHA, 3);
    assert_eq!(R_SEARCH, 4);
    assert_eq!(R_STORE, 8);
    assert_eq!(M_SEARCH, 5);
    assert_eq!(M_STORE, 9);
    assert_eq!(QUERY_TIMEOUT_MS, 5_000);
    assert_eq!(LOOKUP_MAX_MS, 60_000);
    assert_eq!(Op::Search.r(), 4);
    assert_eq!(Op::Search.m(), 5);
    assert_eq!(Op::Store.r(), 8);
    assert_eq!(Op::Store.m(), 9);
}

#[test]
fn alpha_asks_the_three_closest_unqueried() {
    // "Query the α = 3 (initial) closest not-yet-queried candidates".
    let mut l = Lookup::new([0u8; 16], Op::Search, seeds(6), 0);
    let asked = l.next(0);
    assert_eq!(asked.len(), ALPHA);
    // Distances 1, 2, 4 are the three smallest of 1..32.
    assert_eq!(
        asked.iter().map(|c| c.node_id).collect::<Vec<_>>(),
        vec![near(0), near(1), near(2)]
    );
    // The next step does not repeat them.
    let more = l.next(10);
    assert_eq!(more.len(), ALPHA);
    assert_eq!(
        more.iter().map(|c| c.node_id).collect::<Vec<_>>(),
        vec![near(3), near(4), near(5)]
    );
}

#[test]
fn the_closest_set_is_over_verified_candidates_only() {
    // "the R closest VERIFIED candidates" — a returned contact that has not been dialled cannot
    // shorten the set, even when it is nearer than every seed.
    let mut l = Lookup::new([0u8; 16], Op::Search, seeds(4), 0);
    l.on_answer(
        near(0),
        vec![Cand::returned([0u8; 16], Addr::V4([10, 9, 9, 9]), 1)],
    );
    let set = l.closest_set();
    assert_eq!(set.len(), R_SEARCH);
    assert!(
        !set.iter().any(|c| c.node_id == [0u8; 16]),
        "the unverified contact at distance zero is not in the set"
    );
}

#[test]
fn a_set_of_fewer_than_r_verified_nodes_never_completes() {
    // Three seeds and an unverified contact: there are only three verified candidates, so R = 4
    // cannot be reached however many of them answer.
    let mut l = Lookup::new([0u8; 16], Op::Search, seeds(3), 0);
    l.on_answer(
        near(0),
        vec![Cand::returned([0u8; 16], Addr::V4([10, 2, 2, 2]), 1)],
    );
    for k in 1..3 {
        l.on_answer(near(k), Vec::new());
    }
    assert_eq!(l.answered(), 3);
    assert_eq!(l.closest_set().len(), 3);
    assert!(!l.closest_complete(), "fewer than R verified");
    assert!(!l.done(), "and M alone is not enough");
    // The unverified contact does become a candidate, so the walk can still ask it.
    let nxt = l.next(10);
    assert_eq!(nxt.len(), 1);
    assert_eq!(nxt[0].node_id, [0u8; 16], "the closest unqueried");
    assert!(!nxt[0].verified, "and it is still unverified");
}

#[test]
fn a_closer_unqueried_candidate_blocks_the_stop() {
    // Five seeds; the four closest answered. A contact at distance 5 is CLOSER than the fourth
    // of them (distance 8) and unqueried, so the walk may not stop.
    let mut l = Lookup::new([0u8; 16], Op::Search, seeds(6), 0);
    let asked = l.next(0);
    for c in &asked {
        l.on_answer(c.node_id, Vec::new());
    }
    let asked = l.next(10);
    let mut closer = [0u8; 16];
    closer.copy_from_slice(&5u128.to_be_bytes());
    l.on_answer(
        asked[0].node_id, // near(3), distance 8
        vec![Cand::returned(closer, Addr::V4([10, 3, 3, 3]), 1)],
    );
    assert!(
        !l.closest_set().iter().any(|c| c.node_id == closer),
        "unverified, so not in the set"
    );
    assert!(
        !l.closest_complete(),
        "a still-queryable candidate closer than the furthest of the set blocks the stop"
    );
    // Asking it and having it answer lets the set complete — and it takes a place in it.
    let nxt = l.next(20);
    assert_eq!(nxt[0].node_id, closer, "the closest unqueried first");
    l.on_answer(closer, Vec::new());
    assert!(l.closest_complete());
    assert_eq!(l.closest_set().len(), R_SEARCH);
    assert!(
        l.closest_set().iter().any(|c| c.node_id == closer),
        "the answered contact is verified and takes the fourth place"
    );
}

#[test]
fn m_counts_distinct_node_ids_so_a_dual_stack_answer_counts_once() {
    // "R and M count distinct node IDs: a dual-stack node's two entries are one node."
    let mut l = Lookup::new([0u8; 16], Op::Store, seeds(12), 0);
    // The same node answers twice, once per family.
    l.on_answer(near(0), Vec::new());
    l.on_answer(near(0), Vec::new());
    assert_eq!(l.answered(), 1, "one node, not two");
    for k in 1..4u32 {
        l.on_answer(near(k), Vec::new());
    }
    assert_eq!(l.answered(), 4);
    assert!(!l.answered_enough(), "M = 9 for a store");
}

#[test]
fn a_dual_stack_node_takes_one_place_in_the_set_and_one_in_m() {
    // A node reached at two addresses is ONE candidate as far as R and M are concerned. The
    // insert path (on_answer) already refuses a second entry for a known ID, so the only way to
    // hold two is to be handed them — which is exactly what a caller merging the routing table's
    // two families does.
    let dup = Cand::seed(near(1), Addr::V4([10, 0, 0, 1]), 1);
    let same = Cand::seed(near(1), v6_of(2), 2);
    let mut l = Lookup::new([0u8; 16], Op::Store, vec![seed(0), dup, same, seed(2)], 0);
    assert_eq!(l.closest_set().len(), 3, "two entries, one node");
    assert_eq!(
        l.closest_set()
            .iter()
            .filter(|c| c.node_id == near(1))
            .count(),
        1
    );
    // And it counts once towards M, not twice.
    l.on_answer(near(0), Vec::new());
    l.on_answer(near(1), Vec::new());
    assert_eq!(l.answered(), 2);
}

#[test]
fn an_unreachable_node_leaves_the_closest_set() {
    // "the R closest VERIFIED candidates" — a dial that never completed cannot hold a place in
    // the set, or the walk would call itself complete over a node that never answered.
    let mut l = Lookup::new(
        [0u8; 16],
        Op::Search,
        vec![seed(0), seed(1), seed(2), seed(3), seed(4)],
        0,
    );
    let asked = l.next(0);
    assert_eq!(asked.len(), 3);
    l.on_unreachable(asked[0].node_id);
    let set = l.closest_set();
    assert_eq!(set.len(), 4, "four verified remain: near1..near4");
    assert!(
        !set.iter().any(|c| c.node_id == near(0)),
        "the unreachable node is out of the set"
    );
}

#[test]
fn distance_xors_and_does_not_merge_shared_bits() {
    // A target that SHARES bits with the ID: XOR clears them, OR would not.
    let target = [0x03u8; 16];
    let mut id = [0x01u8; 16];
    id[15] = 0x01;
    let d = distance(&id, &target);
    assert_eq!(d[0], 0x02, "0x01 ^ 0x03 = 0x02, while 0x01 | 0x03 = 0x03");
    let id2 = [0x03u8; 16];
    assert_eq!(
        distance(&id2, &target),
        [0u8; 16],
        "an ID equal to the target"
    );
}

#[test]
fn failed_nodes_never_count_towards_m_and_errors_count_as_neither() {
    // "Failed nodes don't count towards M"; an Error "doesn't count towards M, counts no failed
    // attempt (it did answer), doesn't reset the count".
    let mut l = Lookup::new([0u8; 16], Op::Search, seeds(6), 0);
    let asked = l.next(0);
    l.on_error(asked[0].node_id);
    l.on_unreachable(asked[1].node_id);
    assert_eq!(l.answered(), 0);
    assert_eq!(
        l.failed_attempts(),
        1,
        "the Error charges no failed attempt"
    );
    let st: Vec<State> = l
        .candidates()
        .iter()
        .filter(|c| c.node_id == asked[0].node_id)
        .map(|c| c.state)
        .collect();
    assert_eq!(st, vec![State::Errored]);
}

#[test]
fn a_query_times_out_at_five_seconds_and_not_before() {
    let mut l = Lookup::new([0u8; 16], Op::Search, seeds(3), 0);
    let asked = l.next(1_000);
    assert_eq!(asked.len(), 3);
    assert!(
        l.expire_queries(1_000 + QUERY_TIMEOUT_MS - 1).is_empty(),
        "4.999 s is not late"
    );
    let failed = l.expire_queries(1_000 + QUERY_TIMEOUT_MS);
    assert_eq!(failed.len(), 3, "counted from the first packet sent");
    assert_eq!(l.failed_attempts(), 3);
}

#[test]
fn the_lookup_ends_at_sixty_seconds_whatever_it_holds() {
    let mut l = Lookup::new([0u8; 16], Op::Search, seeds(10), 0);
    l.next(0);
    assert!(!l.expired());
    l.set_now(LOOKUP_MAX_MS - 1);
    assert!(!l.expired());
    l.set_now(LOOKUP_MAX_MS);
    assert!(l.expired());
    assert!(l.over());
    assert!(
        l.next(LOOKUP_MAX_MS).is_empty(),
        "nothing is asked after the ceiling"
    );
}

#[test]
fn the_minimum_walk_asks_exactly_one_at_a_time() {
    // "While the first condition holds and the second not, requester queries the closest
    // not-yet-queried candidate, one at a time".
    let mut l = Lookup::new([0u8; 16], Op::Search, seeds(12), 0);
    // Answer the four closest so the set completes; that is only 4 answered, M is 5.
    let asked = l.next(0);
    for c in &asked {
        l.on_answer(c.node_id, Vec::new());
    }
    let asked = l.next(10);
    l.on_answer(asked[0].node_id, Vec::new());
    assert!(l.closest_complete());
    assert!(!l.answered_enough());
    let one = l.next(20);
    assert_eq!(one.len(), 1, "one at a time, not α");
    // near(4) and near(5) went out in the second α batch and are still in flight, so the closest
    // candidate that is *not yet queried* is near(6) — "not-yet-queried", not "unanswered".
    assert_eq!(one[0].node_id, near(6), "the closest still-unqueried");
    l.on_answer(one[0].node_id, Vec::new());
    assert!(l.done(), "4 + 1 = M answered and the set complete");
    assert!(l.next(30).is_empty());
}

#[test]
fn a_search_stops_at_five_and_a_store_at_nine() {
    for (op, m) in [(Op::Search, M_SEARCH), (Op::Store, M_STORE)] {
        // R seeds answered, then the minimum walk until M.
        let r = op.r();
        let mut l = Lookup::new([0u8; 16], op, seeds(20), 0);
        let mut k = 0u32;
        while !l.done() {
            let asked = l.next(0);
            assert!(!asked.is_empty(), "the walk must make progress");
            // Answer every node asked, to reach the set and then M.
            for c in &asked {
                k += 1;
                l.on_answer(c.node_id, Vec::new());
            }
            assert!(k < 40, "no runaway");
        }
        assert!(l.answered() >= m, "at least M = {m}");
        assert_eq!(l.closest_set().len(), r);
        assert!(l.answered_enough());
    }
}

#[test]
fn distance_is_the_whole_sixteen_bytes() {
    let a = [0x00u8; 16];
    let mut b = [0x00u8; 16];
    b[15] = 1;
    assert_eq!(distance(&a, &b)[15], 1);
    assert_eq!(distance(&a, &b)[0], 0);
    let mut c = [0u8; 16];
    c[0] = 0x80;
    assert!(
        distance(&a, &c) > distance(&a, &b),
        "the first byte dominates"
    );
    assert_eq!(distance(&a, &a), [0u8; 16]);
}

#[test]
fn an_answer_does_not_add_a_contact_it_already_holds() {
    // Otherwise a walk could grow without bound and ask the same node twice.
    let mut l = Lookup::new([0u8; 16], Op::Search, seeds(2), 0);
    let before = l.candidates().len();
    l.on_answer(near(0), vec![returned(5), returned(5), seed(1)]);
    assert_eq!(l.candidates().len(), before + 1, "only the new ID is added");
}

#[test]
fn reached_never_rises_for_a_node_that_already_answered() {
    let mut l = Lookup::new([0u8; 16], Op::Search, seeds(2), 0);
    let asked = l.next(0);
    l.on_answer(asked[0].node_id, Vec::new());
    // A late Error or a failure report for the same node must not un-answer it.
    l.on_error(asked[0].node_id);
    l.on_unreachable(asked[0].node_id);
    assert_eq!(l.answered(), 1);
    let _ = ids(&l.closest_set());
}
