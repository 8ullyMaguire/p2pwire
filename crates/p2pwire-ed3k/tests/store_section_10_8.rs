//! §10.8's place-taking ladder and its per-address limits, each asserted where the rules
//! disagree rather than where they all say `STORED`.

use p2pwire_ed3k::kadmsg::StoreResult;
use p2pwire_ed3k::store::{
    least_fresh, load_percent, Kept, KeywordTarget, NoteTarget, Refusal, SourceTarget, LEVEL_SIZE,
    MAX_FILES_PER_KEY, MAX_FILES_PER_SITE, MAX_NOTES, MAX_NOTES_PER_HOST, MAX_NOTES_PER_SITE,
    MAX_PER_FILE, MAX_SOURCES,
};

fn file(n: u8) -> [u8; 32] {
    let mut f = [0u8; 32];
    f[0] = n;
    f
}

fn pubkey(n: u8) -> [u8; 16] {
    let mut p = [0u8; 16];
    p[0] = n;
    p
}

fn rec(publisher: u8, site: u64, host: u64, at: u64, f: [u8; 32]) -> Kept {
    Kept {
        publisher: pubkey(publisher),
        site,
        host,
        stored_at: at,
        file: f,
    }
}

#[test]
fn the_limits_are_the_specs_numbers() {
    assert_eq!(LEVEL_SIZE, 100_000);
    assert_eq!(MAX_PER_FILE, 3);
    assert_eq!(MAX_NOTES, 64);
    assert_eq!(MAX_NOTES_PER_HOST, 4);
    assert_eq!(MAX_NOTES_PER_SITE, 8);
    assert_eq!(MAX_SOURCES, 10_000);
    assert_eq!(MAX_FILES_PER_KEY, 1_000);
    assert_eq!(MAX_FILES_PER_SITE, 2_000);
}

#[test]
fn rule_one_replaces_the_same_publisher_whatever_its_site() {
    // §10.8 rule 1: "Record of an already-kept publisher replaces that publisher's record,
    // whatever site. Kept record then has this `Store`'s site."
    let mut t = KeywordTarget::default();
    assert_eq!(
        t.store(rec(1, 100, 100, 10, file(1)), false, 10),
        Ok(StoreResult::Stored)
    );
    // Same publisher, different site: a replacement, not a second place.
    assert_eq!(
        t.store(rec(1, 200, 200, 20, file(1)), false, 20),
        Ok(StoreResult::Stored)
    );
    assert_eq!(t.kept_for(&file(1)).len(), 1, "still one place");
    assert_eq!(t.kept_for(&file(1))[0].site, 200, "the new site");
    assert_eq!(t.kept_for(&file(1))[0].stored_at, 20);
}

#[test]
fn rule_two_replaces_a_held_site_least_fresh_first() {
    // §10.8 rule 2, and the sentence that makes it a rule at all: "So each site holds one
    // place; can't keep two by renewing often." Two records of ONE site can therefore only
    // arise when a rule-1 renewal moves a publisher onto a site that already holds a place.
    let mut t = KeywordTarget::default();
    t.store(rec(1, 10, 10, 10, file(1)), false, 10).unwrap();
    t.store(rec(2, 20, 20, 20, file(1)), false, 20).unwrap();
    t.store(rec(3, 30, 30, 30, file(1)), false, 30).unwrap();
    assert_eq!(t.kept_for(&file(1)).len(), 3);

    // Publisher 1 renews from site 20 (rule 1: same publisher, whatever site). Site 20 now
    // holds two places — publisher 1 (stored at 40) and publisher 2 (stored at 20).
    t.store(rec(1, 20, 20, 40, file(1)), false, 40).unwrap();
    let kept = t.kept_for(&file(1));
    assert_eq!(kept.len(), 3, "a renewal replaces, never adds");
    assert_eq!(
        kept.iter().filter(|k| k.site == 20).count(),
        2,
        "two records of one site, which rule 2 must now resolve"
    );

    // A new publisher from site 20 (rule 2): it takes that site's place, and the one it
    // replaces is the LEAST FRESH of the two — publisher 2 at 20, not publisher 1 at 40.
    assert_eq!(
        t.store(rec(4, 20, 20, 50, file(1)), false, 50),
        Ok(StoreResult::Stored)
    );
    let kept = t.kept_for(&file(1));
    assert_eq!(kept.len(), 3, "the site keeps one place");
    let publishers: Vec<u8> = kept.iter().map(|k| k.publisher[0]).collect();
    assert!(
        publishers.contains(&4),
        "the new record took the place: {publishers:?}"
    );
    assert!(
        !publishers.contains(&2),
        "the least fresh of the site went: {publishers:?}"
    );
    assert!(
        publishers.contains(&1),
        "the more recently stored of the site stayed: {publishers:?}"
    );
}

#[test]
fn rule_three_adds_a_third_site_then_replaces_the_least_fresh() {
    let mut t = KeywordTarget::default();
    for (p, site, at) in [(1, 10, 10), (2, 20, 20)] {
        t.store(rec(p, site, site, at, file(1)), false, at).unwrap();
    }
    assert_eq!(t.kept_for(&file(1)).len(), 2);

    // Third site: added while fewer than 3 kept.
    t.store(rec(3, 30, 30, 30, file(1)), false, 30).unwrap();
    assert_eq!(t.kept_for(&file(1)).len(), 3);

    // Fourth site: replaces the least fresh (publisher 1 at 10).
    t.store(rec(4, 40, 40, 40, file(1)), false, 40).unwrap();
    let kept = t.kept_for(&file(1));
    assert_eq!(kept.len(), 3, "three places, not four");
    let publishers: Vec<u8> = kept.iter().map(|k| k.publisher[0]).collect();
    assert!(!publishers.contains(&1), "least fresh went: {publishers:?}");
    assert!(publishers.contains(&4));
}

#[test]
fn a_signer_store_cannot_take_the_third_place_but_keeps_one_it_holds() {
    // §10.8: "`Store` with `signer` never replaces another publisher's record of another site:
    // where rule 3 would give it such a place → `REJECTED` (not `FULL`: target not full)".
    let mut t = KeywordTarget::default();
    t.store(rec(1, 10, 10, 10, file(1)), false, 10).unwrap();
    t.store(rec(2, 20, 20, 20, file(1)), false, 20).unwrap();
    t.store(rec(3, 30, 30, 30, file(1)), false, 30).unwrap();

    let refused = t.store(rec(4, 40, 40, 40, file(1)), true, 40);
    assert_eq!(refused, Err(Refusal::Rejected), "not FULL");
    assert_eq!(refused.unwrap_err().to_result(), StoreResult::Rejected);
    assert_eq!(
        t.kept_for(&file(1)).len(),
        3,
        "the refused record took no place"
    );
}

#[test]
fn freshness_is_the_node_store_time_not_the_expiry() {
    // §10.8: "Freshness = time the node last stored it, renewal included; `expires`
    // (publisher-chosen) doesn't count." Two records stored at the same second are ordered by
    // the lower publisher key, which is the only tie-break there is.
    let a = rec(9, 1, 1, 100, file(1));
    let b = rec(5, 2, 2, 100, file(1));
    let kept = vec![a, b];
    let i = least_fresh(&kept).expect("two records");
    assert_eq!(
        kept[i].publisher[0], 5,
        "same second: the lower publisher key is least fresh"
    );

    let older = rec(1, 3, 3, 99, file(1));
    let kept = vec![older, rec(1, 4, 4, 500, file(1))];
    assert_eq!(
        least_fresh(&kept).unwrap(),
        0,
        "the earlier stored_at wins over everything"
    );
}

#[test]
fn several_publishers_records_for_one_file_count_once() {
    // §10.8: "Several publishers' records for one file count once", so the level size counts
    // files.
    let mut t = KeywordTarget::default();
    for p in 1..=3u8 {
        t.store(rec(p, u64::from(p), u64::from(p), 10, file(1)), false, 10)
            .unwrap();
    }
    assert_eq!(t.kept().len(), 3, "three records");
    assert_eq!(t.files(), 1, "but one file");
}

#[test]
fn the_load_percent_rounds_down_and_saturates() {
    // §10.3/§10.8: `load` is "0..100: files held under this target, in percent of the level
    // size".
    assert_eq!(load_percent(0), 0);
    assert_eq!(load_percent(1), 0, "one file is 0 % of 100,000");
    assert_eq!(load_percent(LEVEL_SIZE / 100), 1, "1,000 files is 1 %");
    assert_eq!(load_percent(LEVEL_SIZE / 2), 50);
    assert_eq!(load_percent(LEVEL_SIZE), 100);
    assert_eq!(load_percent(LEVEL_SIZE * 2), 100, "saturates at 100");
}

#[test]
fn a_note_target_holds_sixty_four_and_refuses_a_further_publisher_with_full() {
    // §10.8: "File target keeps at most 64 notes; note of a further publisher → `FULL`, held
    // one renewed."
    let mut t = NoteTarget::default();
    // Distinct hosts and sites so the per-address limits never fire first.
    for p in 0..MAX_NOTES as u16 {
        let k = Kept {
            publisher: {
                let mut x = [0u8; 16];
                x[..2].copy_from_slice(&p.to_le_bytes());
                x
            },
            site: u64::from(p) + 1000,
            host: u64::from(p) + 1000,
            stored_at: u64::from(p),
            file: file(1),
        };
        assert_eq!(
            t.store(k, u64::from(p)),
            Ok(StoreResult::Stored),
            "note {p}"
        );
    }
    assert_eq!(t.len(), MAX_NOTES);

    let extra = Kept {
        publisher: [0xee; 16],
        site: 99_999,
        host: 99_999,
        stored_at: 1,
        file: file(1),
    };
    assert_eq!(
        t.store(extra, 1),
        Err(Refusal::Full),
        "a further publisher at 64 notes"
    );
}

#[test]
fn a_renewal_by_a_held_publisher_is_never_counted_again() {
    let mut t = NoteTarget::default();
    let k = rec(1, 10, 10, 10, file(1));
    assert_eq!(t.store(k.clone(), 10), Ok(StoreResult::Stored));
    assert_eq!(
        t.store(rec(1, 10, 10, 20, file(1)), 20),
        Ok(StoreResult::Stored)
    );
    assert_eq!(t.len(), 1, "one note, renewed");
}

#[test]
fn four_notes_from_one_host_and_eight_from_one_site_are_refused() {
    // §10.8: "At most 4 of them come from one publisher host address and 8 from one publisher
    // site; a further one from there → `REJECTED`."
    let mut t = NoteTarget::default();
    for p in 1..=MAX_NOTES_PER_HOST as u8 {
        let k = rec(p, 500, 42, u64::from(p), file(1));
        assert_eq!(t.store(k, 1), Ok(StoreResult::Stored), "host note {p}");
    }
    assert_eq!(
        t.store(rec(9, 500, 42, 9, file(1)), 1),
        Err(Refusal::Rejected),
        "a fifth from one host address"
    );

    // A different host in the same site passes the host limit, up to the site's 8.
    let mut t = NoteTarget::default();
    for p in 0..MAX_NOTES_PER_SITE as u8 {
        let host = 100 + u64::from(p);
        assert_eq!(
            t.store(rec(p, 500, host, u64::from(p), file(1)), 1),
            Ok(StoreResult::Stored),
            "site note {p}"
        );
    }
    assert_eq!(
        t.store(rec(200, 500, 999, 1, file(1)), 1),
        Err(Refusal::Rejected),
        "a ninth from one site"
    );
}

#[test]
fn a_source_target_holds_ten_thousand_and_refuses_a_further_node_with_full() {
    let mut t = SourceTarget::default();
    for p in 0..MAX_SOURCES as u32 {
        let mut publisher = [0u8; 16];
        publisher[..4].copy_from_slice(&p.to_le_bytes());
        let k = Kept {
            publisher,
            site: u64::from(p),
            host: u64::from(p),
            stored_at: u64::from(p),
            file: file(1),
        };
        assert_eq!(t.store(k, u64::from(p)), Ok(StoreResult::Stored));
    }
    assert_eq!(t.len(), MAX_SOURCES);
    // A publisher that cannot collide with the loop's (which only ever fills bytes 0..4).
    let mut fresh = [0u8; 16];
    fresh[15] = 0xff;
    let extra = Kept {
        publisher: fresh,
        site: 1,
        host: 1,
        stored_at: 1,
        file: file(1),
    };
    assert_eq!(
        t.store(extra, 1),
        Err(Refusal::Full),
        "a further node at 10,000"
    );
}
