//! §10.7's small-order rule, with the vector that shows why the spec spells it out.
//!
//! §10.7: "A and R MUST NOT be of small order ... Looser libraries need these checks in
//! front: e.g. Go's `crypto/ed25519.Verify` accepts small-order R and A and a non-canonical A."
//!
//! Oracle (`go run small.go`, Go's standard library):
//!
//! ```text
//! A   0100000000000000000000000000000000000000000000000000000000000000
//! sig 0100000000000000000000000000000000000000000000000000000000000000
//!     0000000000000000000000000000000000000000000000000000000000000000
//! Go ed25519.Verify accepts small-order A and R: true
//! ```
//!
//! That is the identity point (`y = 1`, sign bit 0) as both `A` and `R`, with `S = 0`: it
//! "verifies" over ANY message. Go says true; §10.7 says the record is invalid, and so must
//! we. This is the test that distinguishes strict verification from loose verification —
//! without it the two are indistinguishable on every other input.

use p2pwire_ed3k::record::{verify_record, RecordError, Signed, Signature, ALG_ED25519};

const TARGET: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];

/// The identity point: `y = 1`, sign bit 0.
fn identity_point() -> [u8; 32] {
    let mut p = [0u8; 32];
    p[0] = 0x01;
    p
}

fn identity_signature() -> Vec<u8> {
    let mut s = vec![0u8; 64];
    s[..32].copy_from_slice(&identity_point());
    s
}

#[test]
fn a_small_order_key_and_r_are_refused_even_though_go_accepts_them() {
    let signed = Signed {
        body: vec![0x08, 0xc0, 0x84, 0x3d], // Record{expires: 1000000}
        key: None,
        sigs: vec![Signature {
            alg: ALG_ED25519,
            sig: identity_signature(),
        }],
    };
    assert_eq!(
        verify_record(&signed, 2, &TARGET, &identity_point(), 999_999),
        Err(RecordError::BadSignature),
        "§10.7: A and R MUST NOT be of small order, though Go's Verify says true"
    );
}

#[test]
fn the_identity_signature_verifies_over_any_message_in_go_but_never_here() {
    // The same (A, R, S = 0) triple would "verify" any preimage at all, which is why it
    // must be refused structurally rather than by checking a signature equation.
    let signed = Signed {
        body: vec![0x08, 0x01],
        key: None,
        sigs: vec![Signature {
            alg: ALG_ED25519,
            sig: identity_signature(),
        }],
    };
    for kind in [1u8, 2, 3, 18] {
        assert_eq!(
            verify_record(&signed, kind, &TARGET, &identity_point(), 0),
            Err(RecordError::BadSignature),
            "kind {kind}"
        );
    }
}

#[test]
fn the_required_algorithm_is_ed25519_and_its_number_is_one() {
    // §10.7's `Signature`: "uint32 alg = 1; // 1 = Ed25519; 0 (absent) is invalid".
    assert_eq!(ALG_ED25519, 1);
    let mut signed = Signed {
        body: vec![0x08, 0xc0, 0x84, 0x3d],
        key: None,
        sigs: vec![Signature {
            alg: 2,
            sig: vec![0u8; 64],
        }],
    };
    assert_eq!(
        verify_record(&signed, 2, &TARGET, &[1u8; 32], 0),
        Err(RecordError::MissingRequired),
        "alg 2 is not Ed25519, so the required set is unmet"
    );
    signed.sigs[0].alg = ALG_ED25519;
    assert_ne!(
        verify_record(&signed, 2, &TARGET, &[1u8; 32], 0),
        Err(RecordError::MissingRequired),
        "alg 1 satisfies the required set (and then fails on the signature)"
    );
}
