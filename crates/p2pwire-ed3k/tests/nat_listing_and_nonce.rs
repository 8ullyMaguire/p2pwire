//! Three §9 rules that the first table did not distinguish.
//!
//! Each mutant survived for the same reason: the test data had no instance where the rule
//! and its negation give different answers.

use p2pwire_ed3k::messages::HelloError;
use p2pwire_ed3k::nat::{relay_lists, Punch, RelayRef};

#[test]
fn a_both_family_relay_outranks_one_chosen_later() {
    // §9.4: "those with endpoints in both families first and, **among equals**, the ones it
    // chose last". The preference for both-family relays is not a tie-break: it wins even
    // when the single-family relay was chosen later.
    let relays = [
        RelayRef {
            id: 1,
            has4: true,
            has6: true,
            chosen: 1,
        },
        RelayRef {
            id: 2,
            has4: true,
            has6: false,
            chosen: 9,
        },
    ];
    let (r4, _) = relay_lists(false, true, false, true, &relays);
    assert_eq!(
        r4,
        vec![1, 2],
        "the both-family relay first, even though it was chosen first"
    );

    // And between two both-family relays, the later chosen leads.
    let relays = [
        RelayRef {
            id: 3,
            has4: true,
            has6: true,
            chosen: 4,
        },
        RelayRef {
            id: 4,
            has4: true,
            has6: true,
            chosen: 7,
        },
    ];
    let (r4, _) = relay_lists(false, true, false, true, &relays);
    assert_eq!(r4, vec![4, 3], "among equals, chose last first");
}

#[test]
fn a_node_open_in_both_families_lists_no_relays() {
    // §9.4: a node keeps reservations "while it has an address in a family where it is not
    // `open`". Open in both, it holds none, so both lists are empty.
    let relays = [
        RelayRef {
            id: 1,
            has4: true,
            has6: true,
            chosen: 1,
        },
        RelayRef {
            id: 2,
            has4: true,
            has6: true,
            chosen: 2,
        },
    ];
    let (r4, r6) = relay_lists(true, true, true, true, &relays);
    assert!(r4.is_empty(), "no reservation, nothing to list");
    assert!(r6.is_empty());
}

#[test]
fn a_fixed64_nonce_of_fewer_than_eight_bytes_is_malformed() {
    // §9.5's `fixed64 nonce = 5` is wire type 1: exactly eight bytes. A short one cannot be
    // read, and truncating the value would silently change the nonce the PROBE must carry.
    for len in 0..8usize {
        let mut buf = vec![0x29]; // key: field 5, wire type 1
        buf.extend(std::iter::repeat_n(0xabu8, len));
        assert_eq!(
            Punch::decode(&buf),
            Err(HelloError::Malformed),
            "a fixed64 of {len} bytes"
        );
    }
    // Exactly eight is fine.
    let mut buf = vec![0x29];
    buf.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let p = Punch::decode(&buf).expect("eight bytes");
    assert_eq!(p.nonce, u64::from_le_bytes([1, 2, 3, 4, 5, 6, 7, 8]));
}
