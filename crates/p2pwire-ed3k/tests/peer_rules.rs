//! The two `Peer`/`FileInfo` rules with no case: a node ID is 16 bytes, and `partial` is
//! field 10 — one of the two fields §5.4 puts *after* the gap where an extension lives.

use p2pwire_ed3k::messages::HelloError;
use p2pwire_ed3k::peer::{FileInfo, Peer, NODE_ID_LEN};

#[test]
fn a_peer_id_that_is_not_sixteen_bytes_is_malformed() {
    // §6.1: a node ID is 16 bytes. Field 1, 15 bytes.
    let mut short = vec![0x0a, 15];
    short.extend(std::iter::repeat(0xaau8).take(15));
    assert_eq!(
        Peer::decode(&short),
        Err(HelloError::BadEndpoint { len: 15, want: NODE_ID_LEN })
    );
    assert_eq!(NODE_ID_LEN, 16);

    let mut ok = vec![0x0a, 16];
    ok.extend(std::iter::repeat(0xaau8).take(16));
    assert_eq!(Peer::decode(&ok).unwrap().id.len(), 16);
}

#[test]
fn partial_is_field_ten() {
    // §5.4 gives `partial = 10`. Key = (10<<3)|0 = 0x50. A wrong field number would either
    // be skipped or land in another field, so both directions are checked.
    let f = FileInfo::decode(&[0x50, 0x07]).expect("field 10 varint");
    assert_eq!(f.partial, 7);

    let mut round = FileInfo::default();
    round.partial = 9;
    assert_eq!(round.encode(), vec![0x50, 0x09], "written as field 10, value 9");
    assert_eq!(FileInfo::decode(&round.encode()).unwrap().partial, 9);
}

#[test]
fn a_value_at_field_nine_is_skipped_not_read_as_partial() {
    // §5.4 reserves field 9 for an extension outside version 1, so it must not fill `partial`.
    // Key = (9<<3)|0 = 0x48.
    let f = FileInfo::decode(&[0x48, 0x63]).expect("unknown field 9 is skipped");
    assert_eq!(f.partial, 0, "field 9 is not partial");
}
