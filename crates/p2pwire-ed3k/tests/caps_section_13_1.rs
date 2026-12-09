//! §13.1's capability table and §16's dispatch rule: which types a node answers, which bit
//! each one needs, and the `ROUTER` exception that keeps a router storing every kind.

use p2pwire_ed3k::caps::{
    dispatch, kind_bits, message_bits, record_kind_in_v1, sender_may_set, stores_kind, Dispatch,
    ANON, BROWSE, CAPS_DEFINED, CHAT, CORE_MESSAGES, CREDIT, ED2K, FREE, FREE_FIRST, FREE_LAST,
    GATEWAY, HOP, HTTP, INDEX, LAN, LEVELS, LINKS, LIVE, MARKET, NAMES, OPTIONAL_MESSAGES, PAID,
    PROXY, PUBSUB, PUZZLE, RELAY, RESERVED_V1, ROOM, ROUTER, SERVICE, SETS, UNUSED_V1,
    V1_RECORD_KIND_MAX,
};

#[test]
fn every_bit_is_its_own_power_of_two() {
    // §13.1's bit column, one assertion per row.
    let table: &[(u32, u32, &str)] = &[
        (ROUTER, 0, "ROUTER"),
        (RELAY, 1, "RELAY"),
        (INDEX, 2, "INDEX"),
        (BROWSE, 3, "BROWSE"),
        (CHAT, 4, "CHAT"),
        (FREE, 5, "free"),
        (ED2K, 6, "ED2K"),
        (PUZZLE, 7, "PUZZLE"),
        (LEVELS, 8, "LEVELS"),
        (HTTP, 9, "HTTP"),
        (SETS, 10, "SETS"),
        (LIVE, 11, "LIVE"),
        (PUBSUB, 12, "PUBSUB"),
        (LAN, 13, "LAN"),
        (ANON, 14, "ANON"),
        (HOP, 15, "HOP"),
        (CREDIT, 16, "CREDIT"),
        (LINKS, 17, "LINKS"),
        (PAID, 18, "PAID"),
        (ROOM, 19, "ROOM"),
        (NAMES, 20, "NAMES"),
        (MARKET, 21, "MARKET"),
        (GATEWAY, 22, "GATEWAY"),
        (PROXY, 23, "PROXY"),
        (SERVICE, 24, "SERVICE"),
    ];
    for (value, bit, name) in table {
        assert_eq!(*value, 1u32 << bit, "{name} is bit {bit}");
    }
    assert_eq!(CAPS_DEFINED, (1u32 << 25) - 1, "bits 0..=24, nothing above");
    assert_eq!(RESERVED_V1, PUZZLE | LEVELS);
}

#[test]
fn a_sender_may_not_announce_the_free_or_reserved_bits() {
    // §13.1: bit 5 "Senders leave it 0"; bits 7 and 8 "MUST be 0 in version 1".
    for bit in 0..=24u32 {
        let one = 1u32 << bit;
        let allowed = bit != 5 && bit != 7 && bit != 8;
        assert_eq!(sender_may_set(one), allowed, "bit {bit}");
    }
    // Multi-bit masks are not "a bit".
    assert!(!sender_may_set(ROUTER | RELAY));
    assert!(!sender_may_set(0));
}

#[test]
fn the_tables_are_the_specs_two_and_their_counts_agree() {
    // 15 core types, 37 optional ones, and 16 released numbers between them.
    assert_eq!(CORE_MESSAGES.len(), 15);
    assert_eq!(
        CORE_MESSAGES,
        &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 17, 38]
    );
    assert_eq!(OPTIONAL_MESSAGES.len(), 37);
    // Every optional type has at least one bit, and no type appears twice.
    let mut seen = Vec::new();
    for (t, bits) in OPTIONAL_MESSAGES {
        assert!(!bits.is_empty(), "type {t} has no gating bit");
        assert!(!seen.contains(t), "type {t} appears twice");
        seen.push(*t);
    }
    // The released range and the one unused number are neither core nor optional.
    assert_eq!(UNUSED_V1, &[28]);
    assert_eq!(dispatch(28, u32::MAX), Dispatch::Unsupported);
    for t in FREE_FIRST..=FREE_LAST {
        assert!(!CORE_MESSAGES.contains(&t));
        assert_eq!(message_bits(t), None, "type {t} is free");
        assert_eq!(dispatch(t, u32::MAX), Dispatch::Unsupported, "type {t}");
    }
    // And the three sets are disjoint, covering 1..=69 except the free range.
    for t in 1..=69u8 {
        if UNUSED_V1.contains(&t) || (FREE_FIRST..=FREE_LAST).contains(&t) {
            continue;
        }
        let core = CORE_MESSAGES.contains(&t);
        let opt = message_bits(t).is_some();
        assert_ne!(
            core, opt,
            "type {t} must be exactly one of core or optional"
        );
    }
}

#[test]
fn a_core_type_is_answered_whatever_the_caps() {
    // §5.2: core messages are not gated by any bit.
    for t in CORE_MESSAGES {
        for caps in [0u32, ROUTER, u32::MAX] {
            assert_eq!(dispatch(*t, caps), Dispatch::Core, "type {t}");
        }
    }
}

#[test]
fn an_optional_type_needs_its_bit_or_it_is_unsupported() {
    // §13.1's last paragraph: "A node without the capability answers the message types with
    // Error{UNSUPPORTED}".
    for (t, bits) in OPTIONAL_MESSAGES {
        for bit in *bits {
            assert_eq!(dispatch(*t, *bit), Dispatch::Handled, "type {t}, bit {bit}");
        }
        assert_eq!(
            dispatch(*t, 0),
            Dispatch::Unsupported,
            "type {t} with no caps"
        );
        // A bit that is NOT one of its own does not help: 0b1 for a CHAT type is ROUTER, and
        // ROUTER does not enable chat.
        let other = CAPS_DEFINED & !bits.iter().fold(0u32, |a, b| a | b);
        assert_eq!(
            dispatch(*t, other),
            Dispatch::Unsupported,
            "type {t} with every OTHER bit set"
        );
    }
}

#[test]
fn an_unknown_type_is_unsupported_and_not_a_parse_error() {
    // §16: "Additive changes use ... new message types (answered with UNSUPPORTED)".
    assert_eq!(dispatch(0, u32::MAX), Dispatch::Unsupported);
    assert_eq!(dispatch(70, u32::MAX), Dispatch::Unsupported);
    assert_eq!(dispatch(255, u32::MAX), Dispatch::Unsupported);
    // The two core types that sit INSIDE the optional range prove the tables are not a range
    // test: 17 is SlotOffer and 38 is BadBlock, both §12.
    assert_eq!(dispatch(17, 0), Dispatch::Core);
    assert_eq!(dispatch(38, 0), Dispatch::Core);
}

#[test]
fn the_message_bit_map_names_the_extensions_own_types() {
    // Spot checks taken from §13.1's own rows, one per extension that has message types.
    assert_eq!(message_bits(14), Some(&[BROWSE][..]));
    assert_eq!(message_bits(18), Some(&[CHAT][..]));
    assert_eq!(message_bits(21), Some(&[LIVE][..]));
    assert_eq!(message_bits(23), Some(&[PUBSUB][..]));
    assert_eq!(message_bits(25), Some(&[LAN][..]));
    assert_eq!(message_bits(37), Some(&[CREDIT][..]));
    assert_eq!(message_bits(41), Some(&[PAID][..]));
    assert_eq!(message_bits(42), Some(&[ROOM][..]));
    assert_eq!(message_bits(45), Some(&[NAMES][..]));
    assert_eq!(message_bits(47), Some(&[MARKET][..]));
    assert_eq!(message_bits(65), Some(&[GATEWAY][..]));
    assert_eq!(message_bits(67), Some(&[ROOM][..]));
    assert_eq!(message_bits(69), Some(&[SERVICE][..]));
    // The hop group's two bits, as the module's note says.
    assert_eq!(message_bits(39), Some(&[ANON, HOP][..]));
    assert_eq!(message_bits(33), Some(&[ANON, HOP][..]));
    // A core type has no bits at all.
    assert_eq!(message_bits(1), None);
}

#[test]
fn version_one_record_kinds_run_from_one_to_eighteen() {
    // §13.1: "So version-1 record kinds are 1 to 18."
    assert_eq!(V1_RECORD_KIND_MAX, 18);
    assert!(!record_kind_in_v1(0));
    for k in 1..=18 {
        assert!(record_kind_in_v1(k), "kind {k}");
    }
    assert!(!record_kind_in_v1(19));
    assert!(!record_kind_in_v1(255));
}

#[test]
fn a_router_stores_every_kind_without_the_bit() {
    // §13.1: "a ROUTER stores, checks and returns records of every kind in this table ...
    // whether or not it sets the bit".
    for kind in 1..=18 {
        assert!(stores_kind(kind, ROUTER), "kind {kind} at a router");
    }
    // A leaf with no bits stores only the kinds that need none.
    assert!(stores_kind(1, 0), "SOURCE needs no bit");
    assert!(stores_kind(2, 0), "KEYWORD needs no bit");
    assert!(stores_kind(10, 0), "finding a known node needs no bit");
    assert!(stores_kind(13, 0), "alias needs no bit");
    assert!(stores_kind(16, 0), "offline messages need no bit");
    assert!(!stores_kind(4, 0), "file sets need SETS");
    assert!(!stores_kind(18, 0), "services need SERVICE");
    // And a kind above 18 is not stored by anybody.
    assert!(!stores_kind(19, u32::MAX));
}

#[test]
fn each_record_kind_needs_its_own_bit() {
    // §13.1's "Wire elements" column.
    assert_eq!(kind_bits(4), &[SETS]);
    assert_eq!(kind_bits(5), &[SETS]);
    assert_eq!(kind_bits(6), &[LIVE]);
    // Kind 7 is claimed by two rows: pub/sub and rooms.
    assert_eq!(kind_bits(7), &[PUBSUB, ROOM]);
    assert_eq!(kind_bits(8), &[SETS], "hidden sets ride SETS");
    assert_eq!(kind_bits(9), &[SETS], "multi-author sets ride SETS");
    assert_eq!(kind_bits(11), &[ANON, HOP]);
    assert_eq!(kind_bits(12), &[ANON, HOP]);
    assert_eq!(kind_bits(14), &[NAMES]);
    assert_eq!(kind_bits(15), &[NAMES]);
    assert_eq!(kind_bits(17), &[PROXY]);
    assert_eq!(kind_bits(18), &[SERVICE]);

    // A kind whose bit is missing is refused, and the right bit is enough.
    assert!(!stores_kind(6, 0));
    assert!(stores_kind(6, LIVE));
    assert!(stores_kind(7, PUBSUB));
    assert!(stores_kind(7, ROOM), "either row's bit is enough");
    assert!(!stores_kind(6, HOP));
}
