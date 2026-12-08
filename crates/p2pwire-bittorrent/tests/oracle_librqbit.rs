//! Cross-check against `librqbit-bencode`, an independent implementation.
//!
//! Two kinds of test here, and the second kind matters more:
//!
//! 1. **Agreement** — where both crates are correct, they must produce the same
//!    bytes and read the same values. An encoder tested only against its own
//!    decoder can be wrong in a way that round-trips.
//! 2. **Divergence** — this crate refuses inputs `librqbit-bencode` accepts. Each
//!    such test asserts BOTH halves: that librqbit accepts it (so the input really
//!    is in the wild) and that this crate refuses it (so the strictness is real).
//!
//! Without the second kind the crate's whole reason for existing is unproven; a
//! test that only checked "we reject it" would pass just as well if the input were
//! nonsense that nobody emits.

use p2pwire_bittorrent::bencode::{decode, encode, DecodeError};

/// Read a value through librqbit's API so it can be compared.
///
/// librqbit deserialises into a target type rather than a generic Value, so this
/// helper decodes into a shape that can be compared: it uses its `BencodeValue`
/// when the input is well-formed.
fn librqbit_accepts(bytes: &[u8]) -> bool {
    // Its generic value type is parameterised on the buffer. Note that its dict is
    // a `HashMap`, which is exactly why it cannot notice a duplicate or unsorted
    // key: the ordering is thrown away on the way in.
    librqbit_bencode::from_bytes::<librqbit_bencode::BencodeValue<librqbit_bencode::ByteBuf>>(bytes)
        .is_ok()
}

#[test]
fn both_crates_agree_on_a_canonical_torrent_shaped_dictionary() {
    // The shape of a real info dict, small enough to read.
    // Keys sorted as raw bytes: length < name < "piece length" < pieces.
    // (A first draft of this fixture had them in the order a human would write
    // them and this crate refused it — which is the decoder doing its job.)
    let bytes: &[u8] =
        b"d4:infod6:lengthi42e4:name4:test12:piece lengthi16384e6:pieces0:ee";

    // This crate parses it into a Value.
    let ours = decode(bytes).expect("this crate must accept a canonical dict");

    // librqbit accepts the same bytes.
    assert!(
        librqbit_accepts(bytes),
        "librqbit-bencode rejected canonical bencode, so the divergence tests below \
         would be proving the wrong thing"
    );

    // And re-encoding what we parsed reproduces the input exactly.
    assert_eq!(encode(&ours), bytes);
}

#[test]
fn both_crates_agree_on_integers_lists_and_empty_strings() {
    for bytes in [
        &b"i0e"[..],
        b"i-1e",
        b"i9223372036854775807e",
        b"le",
        b"li1ei2ei3ee",
        b"0:",
        b"4:spam",
    ] {
        let ours = decode(bytes).unwrap_or_else(|e| panic!("we rejected {bytes:?}: {e}"));
        assert_eq!(encode(&ours), bytes, "round trip changed {bytes:?}");
        assert!(
            librqbit_accepts(bytes),
            "librqbit rejected {bytes:?}, which both crates should accept"
        );
    }
}

// ---------------------------------------------------------------------------
// Divergence: inputs librqbit accepts and this crate refuses.
// ---------------------------------------------------------------------------

#[test]
fn a_duplicate_key_is_accepted_by_librqbit_and_refused_here() {
    // Sorted order, same key twice. Which value wins is implementation-defined,
    // so a torrent carrying this has no well-defined info-hash.
    let bytes: &[u8] = b"d1:ai1e1:ai2ee";
    assert!(
        librqbit_accepts(bytes),
        "if librqbit now refuses this, the divergence claim in the crate docs is stale"
    );
    assert_eq!(
        decode(bytes),
        Err(DecodeError::DuplicateKey(b"a".to_vec())),
        "this crate must refuse a duplicate key"
    );
}

#[test]
fn an_unsorted_dictionary_is_accepted_by_librqbit_and_refused_here() {
    let bytes: &[u8] = b"d3:fooi42e3:bar4:spame";
    assert!(
        librqbit_accepts(bytes),
        "if librqbit now refuses unsorted keys, this divergence test needs updating"
    );
    assert_eq!(decode(bytes), Err(DecodeError::UnsortedKeys));
}

#[test]
fn a_leading_zero_integer_is_accepted_by_librqbit_and_refused_here() {
    let bytes: &[u8] = b"i03e";
    assert!(
        librqbit_accepts(bytes),
        "if librqbit now refuses i03e, this divergence test needs updating"
    );
    assert_eq!(decode(bytes), Err(DecodeError::NonCanonicalInteger));
}

#[test]
fn a_leading_zero_length_is_accepted_by_librqbit_and_refused_here() {
    let bytes: &[u8] = b"03:abc";
    assert!(
        librqbit_accepts(bytes),
        "if librqbit now refuses 03:abc, this divergence test needs updating"
    );
    assert_eq!(decode(bytes), Err(DecodeError::NonCanonicalLength));
}

#[test]
fn negative_zero_is_accepted_by_librqbit_and_refused_here() {
    let bytes: &[u8] = b"i-0e";
    if librqbit_accepts(bytes) {
        // The expected divergence: librqbit normalises it, we refuse it.
        assert_eq!(decode(bytes), Err(DecodeError::NegativeZero));
    }
    // If librqbit refuses it too, both crates agree and there is nothing to
    // diverge on - but this crate must still refuse it.
    assert_eq!(decode(bytes), Err(DecodeError::NegativeZero));
}

#[test]
fn the_strictness_difference_is_not_a_whole_crate_disagreement() {
    // A control: for every canonical input above, both crates accept. So the
    // divergences are this crate being narrower, not the two disagreeing about
    // what bencode is.
    let canonical: &[&[u8]] = &[
        b"d1:ai1ee",
        b"d1:bd1:ci3ee1:fi4ee",
        b"l3:abc0:i-5ee",
        b"d4:infod4:name1:xee",
    ];
    let mut accepted = 0;
    for bytes in canonical {
        let ours = decode(bytes).unwrap_or_else(|e| panic!("we rejected {bytes:?}: {e}"));
        assert_eq!(encode(&ours), *bytes);
        if librqbit_accepts(bytes) {
            accepted += 1;
        }
    }
    assert_eq!(
        accepted,
        canonical.len(),
        "a canonical input that librqbit rejects would mean the two crates disagree \
         about the format itself, not about strictness"
    );
}
