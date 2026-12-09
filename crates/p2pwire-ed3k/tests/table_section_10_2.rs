//! §10.2 at every boundary: bucket arithmetic at 0, 1, 127 and 128 shared bits; the two
//! entry gates; K; the dialled-in half-bucket; the retry window's edges; and the offline
//! machine that stops a dead uplink from emptying the table.

use p2pwire_ed3k::table::{
    bucket_needs_lookup, bucket_of, may_enter, needs_reconnect, Entry, Failures, FamilyHealth,
    Refused, Table, Verdict, BUCKETS, BUCKET_TOUCH_SECS, DIALED_IN_MAX, DROP_AFTER, K,
    OFFLINE_FAILED_SITES, OFFLINE_SILENCE_SECS, RETRY_AFTER_SECS, UNVERIFIED_RECONNECT_SECS,
};

fn id(bits: u128) -> [u8; 16] {
    bits.to_be_bytes()
}

fn entry(routing: [u8; 16], dialed_in: bool) -> Entry {
    Entry {
        node_id: routing,
        routing_id: routing,
        dialed_in,
        endpoint: 0,
    }
}

#[test]
fn the_numbers_are_the_specs() {
    assert_eq!(K, 10);
    assert_eq!(BUCKETS, 128);
    assert_eq!(DIALED_IN_MAX, 5, "half of K");
    assert_eq!(DROP_AFTER, 2);
    assert_eq!(RETRY_AFTER_SECS, 300);
    assert_eq!(OFFLINE_SILENCE_SECS, 120);
    assert_eq!(OFFLINE_FAILED_SITES, 4);
}

#[test]
fn a_bucket_index_is_the_count_of_shared_leading_bits() {
    let own = id(0);
    // Nothing in common: the top bit already differs.
    assert_eq!(bucket_of(&own, &id(1u128 << 127)), Some(0));
    // The top bit agrees, the next does not.
    assert_eq!(bucket_of(&own, &id(1u128 << 126)), Some(1));
    // 127 shared bits: only the least significant differs.
    assert_eq!(bucket_of(&own, &id(1)), Some(127));
    // The own ID shares all 128 and has NO bucket: the table is 0..=127.
    assert_eq!(bucket_of(&own, &own), None);
    // And it is symmetric — distance, not direction.
    let a = id(0xdead_beef_0000_0000_0000_0000_0000_0000);
    let b = id(0xdead_beef_8000_0000_0000_0000_0000_0000);
    assert_eq!(bucket_of(&a, &b), Some(32));
    assert_eq!(bucket_of(&b, &a), Some(32));
}

#[test]
fn entry_needs_router_and_an_open_nat_class() {
    // §10.2: "only if it set ROUTER and its Hello on a connection of that family says nat = 1".
    assert!(may_enter(true, 1));
    assert!(!may_enter(true, 0), "unknown is not open");
    assert!(!may_enter(true, 2), "cone is not open");
    assert!(!may_enter(true, 3), "symmetric is not open");
    assert!(!may_enter(false, 1), "open but not a router");
}

#[test]
fn a_bucket_holds_ten_and_refuses_the_eleventh() {
    let own = id(0);
    let mut t = Table::new();
    for i in 0..K {
        // All sharing exactly 3 leading bits with `own`: i << 124 has 4 bits set at the top
        // for i>=8, so build the value explicitly instead.
        let r = (1u128 << 124) | (u128::from(i as u16) << 100);
        assert_eq!(
            bucket_of(&own, &id(r)),
            Some(3),
            "fixture {i}: bit 124 set and every higher bit clear is exactly 3 shared bits"
        );
        assert!(
            t.insert(&own, entry(id(r), false), true, 1).is_ok(),
            "insert {i}"
        );
    }
    assert_eq!(t.len(), K);
    let extra = (1u128 << 124) | (0xffffu128 << 100);
    assert_eq!(bucket_of(&own, &id(extra)), Some(3));
    assert_eq!(
        t.insert(&own, entry(id(extra), false), true, 1),
        Err(Refused::BucketFull)
    );
    assert_eq!(t.len(), K, "a refusal inserts nothing");
}

#[test]
fn five_dialled_in_per_bucket_and_the_sixth_is_refused_even_with_room() {
    // §10.2: "At most half a bucket, 5 of K = 10, may be dialled-in; a further one is not
    // inserted." The bucket below holds 9, so the refusal is the QUOTA and not K.
    let own = id(0);
    let mut t = Table::new();
    for i in 0..DIALED_IN_MAX {
        let r = (1u128 << 124) | (u128::from(i as u16) << 100);
        assert!(t.insert(&own, entry(id(r), true), true, 1).is_ok());
    }
    for i in 5..9 {
        let r = (1u128 << 124) | (u128::from(i as u16) << 100);
        assert!(t.insert(&own, entry(id(r), false), true, 1).is_ok());
    }
    assert_eq!(t.len(), 9);
    let r = (1u128 << 124) | (0xffu128 << 100);
    assert_eq!(
        t.insert(&own, entry(id(r), true), true, 1),
        Err(Refused::DialedInQuota)
    );
    // A contact that did NOT dial in still fits in the tenth place.
    assert!(t.insert(&own, entry(id(r), false), true, 1).is_ok());
    assert_eq!(t.len(), K);
}

#[test]
fn the_own_id_and_a_closed_node_are_refused() {
    let own = id(7);
    let mut t = Table::new();
    assert_eq!(
        t.insert(&own, entry(own, false), true, 1),
        Err(Refused::OwnId)
    );
    let r = (1u128 << 124) | (1u128 << 100);
    assert_eq!(
        t.insert(&own, entry(id(r), false), true, 0),
        Err(Refused::NotRouterOpen)
    );
    assert_eq!(
        t.insert(&own, entry(id(r), false), false, 1),
        Err(Refused::NotRouterOpen)
    );
    assert!(t.insert(&own, entry(id(r), false), true, 1).is_ok());
}

#[test]
fn rebucketing_places_oldest_first_and_drops_what_no_longer_fits() {
    // §10.2: on an address change "the family's entries are re-bucketed under the new one:
    // placed again oldest first (time of insertion) under the bucket, dialled-in and
    // diversity limits; one that no longer fits is removed".
    let own = id(0);
    let mut t = Table::new();
    // Six dialled-in contacts in bucket 3 under the CURRENT own id, in insertion order.
    let mut order = Vec::new();
    for i in 0..6 {
        let r = (1u128 << 124) | (u128::from(i as u16) << 100);
        let e = entry(id(r), true);
        // `insert` refuses the sixth (quota), so the table holds five and `order` keeps all
        // six only if we push before inserting.
        order.push(e.clone());
        let _ = t.insert(&own, e, true, 1);
    }
    assert_eq!(t.len(), 5);

    // After the change every one of the six lands in the same bucket, where only five may be
    // dialled-in: the sixth in insertion order is the one removed.
    let dropped = t.rebucket(&own, order.clone());
    assert_eq!(t.len(), 5);
    assert_eq!(dropped.len(), 1);
    assert_eq!(
        dropped[0].node_id, order[5].node_id,
        "the newest is removed"
    );
    assert!(t.buckets[3].iter().all(|e| e.node_id != order[5].node_id));
    // The oldest five kept their places, in insertion order.
    let kept: Vec<[u8; 16]> = t.buckets[3].iter().map(|e| e.node_id).collect();
    assert_eq!(
        kept,
        order[..5].iter().map(|e| e.node_id).collect::<Vec<_>>()
    );
}

#[test]
fn a_first_failure_counts_and_a_second_only_after_the_retry_window() {
    // §10.2: "Second attempt 5 min *(initial)* after the first failed. One retry only:
    // further failures before then count as the first, not as a second."
    let mut f = Failures::default();
    assert_eq!(f.failed(1000), Verdict::Keep);
    assert_eq!(f.count, 1);
    assert_eq!(f.first_at, Some(1000));
    // At the last second of the window: still the first.
    assert_eq!(f.failed(1299), Verdict::Keep);
    assert_eq!(f.count, 1);
    assert_eq!(f.first_at, Some(1000), "the window does not slide");
    // At the window's end: the second attempt.
    assert_eq!(f.failed(1300), Verdict::Drop);
    assert_eq!(f.count, DROP_AFTER);
}

#[test]
fn only_a_clean_answer_resets_the_count() {
    // §10.2: "Only a `KadAnswer` counting no failed attempt resets the count; an `Error`
    // neither counts nor resets; a completed connection does not reset."
    let mut f = Failures::default();
    f.failed(0);
    assert_eq!(f.neither(), Verdict::Keep, "an Error");
    assert_eq!(f.count, 1);
    assert_eq!(f.neither(), Verdict::Keep, "a completed connection");
    assert_eq!(f.count, 1, "neither of them resets");
    assert_eq!(f.failed(RETRY_AFTER_SECS), Verdict::Drop, "still armed");
    // A clean answer resets everything, so the next failure starts over.
    f.clean_answer();
    assert_eq!(f.count, 0);
    assert_eq!(f.first_at, None);
    assert_eq!(f.failed(10_000), Verdict::Keep);
    assert_eq!(f.count, 1);
    assert_eq!(f.failed(10_000 + RETRY_AFTER_SECS - 1), Verdict::Keep);
}

#[test]
fn offline_needs_four_sites_and_two_minutes_of_silence() {
    // §10.2 **Own network down**.
    let mut h = FamilyHealth::default();
    h.observe_ok(0);
    for site in 0..3 {
        assert!(!h.observe_failure(site, 10), "3 sites is not enough");
    }
    // Four sites are enough only WITH the silence: at t=10 only 10 s have passed, so the
    // FOURTH failure does not set offline and a 240 s figure cannot rescue it either.
    assert!(
        !h.observe_failure(3, 10),
        "4 sites but 10 s of silence is not 2 min"
    );
    assert!(!h.compute_offline(119), "119 s of silence is not 2 min");
    // `compute_offline` is a predicate and does not itself flip the flag; the observation
    // inside the window does.
    assert!(h.compute_offline(OFFLINE_SILENCE_SECS), "exactly 2 min");
    assert!(!h.offline, "a query does not set the flag");
    assert!(h.observe_failure(99, OFFLINE_SILENCE_SECS));
    assert!(h.offline);
}

#[test]
fn while_offline_nothing_is_counted_or_dropped() {
    let mut h = FamilyHealth::default();
    h.observe_ok(0);
    for site in 0..OFFLINE_FAILED_SITES as u64 {
        h.observe_failure(site, 1);
    }
    assert!(h.observe_failure(99, OFFLINE_SILENCE_SECS + 1));
    assert!(h.offline);
    let mut f = Failures::default();
    assert_eq!(
        h.contact_failed([1u8; 16], &mut f, OFFLINE_SILENCE_SECS + 2),
        Verdict::Held
    );
    assert_eq!(f.count, 0, "no failure counted while offline");
}

#[test]
fn a_second_attempt_with_no_success_since_the_first_is_held_then_lands() {
    // §10.2: "A second failed attempt in a row with no such connection or datagram of that
    // family since the first is held, not counted: it drops the contact at the next such
    // connection or datagram, and is void if the node goes offline first."
    let mut h = FamilyHealth::default();
    h.observe_ok(0);
    let mut f = Failures::default();
    let contact = [0x42u8; 16];
    assert_eq!(h.contact_failed(contact, &mut f, 100), Verdict::Keep);
    // The second attempt at the window's end. No success since t=100 (last_ok was 0 < 100),
    // so it is HELD rather than dropped.
    assert_eq!(
        h.contact_failed(contact, &mut f, 100 + RETRY_AFTER_SECS),
        Verdict::Held
    );
    assert_eq!(h.held_drop, Some(contact));
    // The next connection or datagram applies it.
    assert_eq!(h.observe_ok(500), Some(contact));
    assert_eq!(h.held_drop, None);

    // And with a success BETWEEN the two failures, the second attempt drops at once.
    let mut h = FamilyHealth::default();
    h.observe_ok(0);
    let mut f = Failures::default();
    assert_eq!(h.contact_failed(contact, &mut f, 100), Verdict::Keep);
    h.observe_ok(200);
    assert_eq!(
        h.contact_failed(contact, &mut f, 100 + RETRY_AFTER_SECS),
        Verdict::Drop
    );
    assert_eq!(h.held_drop, None);
}

#[test]
fn going_offline_voids_a_held_drop() {
    // "and is void if the node goes offline first".
    let mut h = FamilyHealth::default();
    h.observe_ok(0);
    let mut f = Failures::default();
    let contact = [9u8; 16];
    h.contact_failed(contact, &mut f, 100);
    assert_eq!(
        h.contact_failed(contact, &mut f, 100 + RETRY_AFTER_SECS),
        Verdict::Held
    );
    assert_eq!(h.held_drop, Some(contact));
    for site in 0..OFFLINE_FAILED_SITES as u64 {
        h.observe_failure(site, 200);
    }
    assert!(h.observe_failure(99, OFFLINE_SILENCE_SECS + 1));
    assert!(h.offline);
    assert_eq!(h.held_drop, None, "void, not applied");
    // And the ending connection does not resurrect it.
    assert_eq!(h.observe_ok(OFFLINE_SILENCE_SECS + 2), None);
    assert!(!h.offline);
}

#[test]
fn a_family_that_never_succeeded_is_not_offline_yet() {
    // `last_ok` is None: the silence has not been measured from anything, so four sites alone
    // cannot call the network down.
    let mut h = FamilyHealth::default();
    for site in 0..OFFLINE_FAILED_SITES as u64 {
        assert!(!h.observe_failure(site, 0));
    }
    assert!(!h.compute_offline(u64::MAX / 2));
}

#[test]
fn maintenance_runs_at_the_hour_boundary() {
    // §10.2 **Maintenance**: both the contact recheck and the bucket lookup fire at 60 min,
    // and neither a second early.
    assert_eq!(UNVERIFIED_RECONNECT_SECS, 3600);
    assert_eq!(BUCKET_TOUCH_SECS, 3600);
    assert!(!needs_reconnect(0, 3599));
    assert!(needs_reconnect(0, 3600));
    assert!(!bucket_needs_lookup(1000, 4599));
    assert!(bucket_needs_lookup(1000, 4600));
}

#[test]
fn a_family_with_no_success_ever_holds_a_second_attempt() {
    // `last_ok` is None: there has been no connection or datagram since the first failure
    // either, so the second attempt is held rather than dropped.
    let mut h = FamilyHealth::default();
    let mut f = Failures::default();
    let contact = [3u8; 16];
    assert_eq!(h.contact_failed(contact, &mut f, 0), Verdict::Keep);
    assert_eq!(
        h.contact_failed(contact, &mut f, RETRY_AFTER_SECS),
        Verdict::Held,
        "no success has ever been seen, so nothing says the contact is gone"
    );
    assert_eq!(h.held_drop, Some(contact));
}

#[test]
fn rebucketing_drops_an_eleventh_entry_in_one_bucket() {
    // The bucket limit binds on re-bucketing even when no contact dialled in.
    let own = id(0);
    let entries: Vec<Entry> = (0..11u16)
        .map(|i| entry(id((1u128 << 124) | (u128::from(i) << 100)), false))
        .collect();
    assert!(entries
        .iter()
        .all(|e| bucket_of(&own, &e.routing_id) == Some(3)));
    let mut t = Table::new();
    let dropped = t.rebucket(&own, entries.clone());
    assert_eq!(t.len(), K, "ten fit");
    assert_eq!(dropped.len(), 1, "and the eleventh is removed");
    assert_eq!(
        dropped[0].node_id, entries[10].node_id,
        "the newest of them"
    );
}
