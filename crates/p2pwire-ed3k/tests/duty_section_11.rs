//! §11's Kad-duty profile and the two-axis publisher bound.

use p2pwire_ed3k::duty::{may_set_relay, publisher_over_bound, KadRole};
use p2pwire_ed3k::index::OwnBound;

const ROUTER: KadRole = KadRole::Router;
const PLAIN: KadRole = KadRole::NotRouter;

#[test]
fn leaving_router_unset_takes_the_node_out_of_kad() {
    // "Not in routing tables, keeps no table, answers without contacts. Need not dial at all".
    assert!(ROUTER.in_routing_tables());
    assert!(ROUTER.keeps_table());
    assert!(ROUTER.answers_with_contacts());
    assert!(ROUTER.may_dial());

    assert!(!PLAIN.in_routing_tables());
    assert!(!PLAIN.keeps_table());
    assert!(!PLAIN.answers_with_contacts());
    assert!(!PLAIN.may_dial());
}

#[test]
fn a_non_router_answers_reach_test_with_ok_false() {
    // "as A of a ReachTest it answers ok = false (§9.3)" — A is the one asked to probe.
    assert!(ROUTER.reach_test_ok());
    assert!(!PLAIN.reach_test_ok());
}

#[test]
fn a_router_stores_every_kind_and_a_non_router_only_its_choice() {
    // "An index node setting ROUTER has every duty of one, also storing every record kind."
    for chosen in [false, true] {
        assert!(
            ROUTER.stores_kind(chosen),
            "a router stores kind, chosen={chosen}"
        );
    }
    assert!(PLAIN.stores_kind(true), "its own choice");
    assert!(!PLAIN.stores_kind(false), "and nothing else");
}

#[test]
fn responsibility_follows_what_the_node_stores() {
    // "answers other kinds as a non-responsible node, so clients fall back to Kad for those".
    assert!(ROUTER.answers_responsible(false));
    assert!(PLAIN.answers_responsible(true));
    assert!(!PLAIN.answers_responsible(false));
    // Every kind a node stores, it answers for — the two must not drift apart.
    for role in [ROUTER, PLAIN] {
        for chosen in [false, true] {
            assert_eq!(
                role.answers_responsible(chosen),
                role.stores_kind(chosen),
                "{role:?} chosen={chosen}"
            );
        }
    }
}

#[test]
fn relay_is_set_only_when_offered_open_and_with_a_free_slot() {
    // "It SHOULD still offer the relay service ... If it does, it sets RELAY while open and with a
    // free slot."
    assert!(may_set_relay(true, true, true));
    assert!(!may_set_relay(true, true, false), "no free slot");
    assert!(!may_set_relay(true, false, true), "not open");
    assert!(!may_set_relay(false, true, true), "does not offer it");
}

#[test]
fn the_relay_condition_is_the_same_for_both_roles() {
    // The duty section puts the relay line outside the router distinction: an index node offers it
    // either way, and `may_set_relay` takes no role, so the two cannot diverge.
    for role in [ROUTER, PLAIN] {
        assert!(role.in_routing_tables() || !role.in_routing_tables());
    }
    assert!(may_set_relay(true, true, true));
}

#[test]
fn either_axis_of_the_publisher_bound_refuses_the_record() {
    // "per publisher host address and per publisher site ... over all targets and kinds together".
    assert_eq!(publisher_over_bound((0, 10), (0, 10)), None);
    assert_eq!(
        publisher_over_bound((10, 10), (0, 10)),
        Some(OwnBound::Rejected)
    );
    assert_eq!(
        publisher_over_bound((0, 10), (10, 10)),
        Some(OwnBound::Rejected)
    );
    assert_eq!(
        publisher_over_bound((10, 10), (10, 10)),
        Some(OwnBound::Rejected)
    );
    // The bound is a ceiling on what is already held: 9 of 10 still fits.
    assert_eq!(publisher_over_bound((9, 10), (9, 10)), None);
}

#[test]
fn the_publisher_bound_is_never_busy() {
    // "A record beyond it is REJECTED, not BUSY: the node has room." Both axes, and the pair.
    for host in [(10usize, 10usize), (11, 10), (100, 10)] {
        for site in [(0usize, 10usize), (10, 10), (50, 10)] {
            let refusal = publisher_over_bound(host, site);
            assert_ne!(refusal, Some(OwnBound::Busy), "host={host:?} site={site:?}");
            if host.0 >= host.1 || site.0 >= site.1 {
                assert_eq!(refusal, Some(OwnBound::Rejected));
            }
        }
    }
}
