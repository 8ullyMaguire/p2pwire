//! §10.7's signatures against a **Go** signer — `crypto/ed25519`, an independent implementation.
//!
//! Oracle (`go run sign.go`, seed = bytes 0x00..0x1f):
//!
//! ```text
//! pub  03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8
//! sig  7dfe7239b82dbc2ee1f55c7412069680421e05feec5b1c04fe75e3d00b86ccb8
//!      bed05aece50061579c245ef3e5e129255a6540371f4ab952301693af80ea9508
//! pre  6564336b207631207265636f72640200112233445566778899aabbccddeeff08c0843d
//! ```
//!
//! with `kind = 2` (KEYWORD), `target = 0011..eeff`, `body = 08c0843d`
//! (`Record{expires: 1000000}`). The preimage is
//! `"ed3k v1 record" ‖ 0x02 ‖ target ‖ body`, which is §10.7's formula byte for byte —
//! so a signature Go produced verifies here, and ours must verify in Go.

use p2pwire_ed3k::record::{
    signing_preimage, verify_record, Record, RecordError, Signature, Signed, ALG_ED25519,
    MAX_SIGNED, RECORD_CONTEXT, SIG_LEN,
};

const TARGET: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];
const GO_PUB: [u8; 32] = [
    0x03, 0xa1, 0x07, 0xbf, 0xf3, 0xce, 0x10, 0xbe, 0x1d, 0x70, 0xdd, 0x18, 0xe7, 0x4b, 0xc0, 0x99,
    0x67, 0xe4, 0xd6, 0x30, 0x9b, 0xa5, 0x0d, 0x5f, 0x1d, 0xdc, 0x86, 0x64, 0x12, 0x55, 0x31, 0xb8,
];
const GO_SIG: &str = "7dfe7239b82dbc2ee1f55c7412069680421e05feec5b1c04fe75e3d00b86ccb8bed05aece50061579c245ef3e5e129255a6540371f4ab952301693af80ea9508";
const BODY: [u8; 6] = [0x08, 0xc0, 0x84, 0x3d, 0x00, 0x00];

fn body() -> Vec<u8> {
    // `Record{expires: 1000000}` — field 1 varint, 1000000 = 0xc0 0x84 0x3d.
    vec![0x08, 0xc0, 0x84, 0x3d]
}

fn go_signed() -> Signed {
    Signed {
        body: body(),
        key: None,
        sigs: vec![Signature {
            alg: ALG_ED25519,
            sig: hex::decode(GO_SIG).unwrap(),
        }],
    }
}

#[test]
fn the_preimage_is_the_specs_three_parts_in_order() {
    let pre = signing_preimage(2, &TARGET, &body());
    assert_eq!(
        hex::encode(&pre),
        "6564336b207631207265636f72640200112233445566778899aabbccddeeff08c0843d",
        "the bytes Go signed"
    );
    assert_eq!(RECORD_CONTEXT, b"ed3k v1 record");
    assert_eq!(pre.len(), RECORD_CONTEXT.len() + 1 + 16 + body().len());
}

#[test]
fn a_go_signature_verifies_here() {
    // `now` below the record's expiry (1000000).
    assert_eq!(
        verify_record(&go_signed(), 2, &TARGET, &GO_PUB, 999_999),
        Ok(())
    );
}

#[test]
fn the_same_signature_fails_under_a_different_kind_or_target() {
    // §10.7: "signed without being sent, so a record can't be replayed under another
    // keyword or file". Both parts must be load-bearing.
    assert_eq!(
        verify_record(&go_signed(), 1, &TARGET, &GO_PUB, 999_999),
        Err(RecordError::BadSignature),
        "kind is in the preimage"
    );
    let mut other = TARGET;
    other[0] ^= 0xff;
    assert_eq!(
        verify_record(&go_signed(), 2, &other, &GO_PUB, 999_999),
        Err(RecordError::BadSignature),
        "target is in the preimage"
    );
}

#[test]
fn a_flipped_signature_byte_does_not_verify() {
    let mut s = go_signed();
    s.sigs[0].sig[10] ^= 0x01;
    assert_eq!(
        verify_record(&s, 2, &TARGET, &GO_PUB, 999_999),
        Err(RecordError::BadSignature)
    );
}

#[test]
fn a_body_changed_after_signing_does_not_verify() {
    let mut s = go_signed();
    s.body = vec![0x08, 0xc1, 0x84, 0x3d];
    assert_eq!(
        verify_record(&s, 2, &TARGET, &GO_PUB, 999_999),
        Err(RecordError::BadSignature),
        "the body is signed"
    );
}

#[test]
fn an_expired_record_is_rejected() {
    // §10.7: `expires` "later than now". At exactly `now` it is not later.
    assert_eq!(
        verify_record(&go_signed(), 2, &TARGET, &GO_PUB, 1_000_000),
        Err(RecordError::BadSignature)
    );
}

#[test]
fn alg_zero_and_duplicate_algs_are_invalid() {
    // §10.7: "a second of the same `alg`, or one with `alg` = 0, makes the record invalid".
    let mut s = go_signed();
    s.sigs[0].alg = 0;
    assert_eq!(
        verify_record(&s, 2, &TARGET, &GO_PUB, 999_999),
        Err(RecordError::BadAlg)
    );

    let mut s = go_signed();
    let mut dup = s.sigs[0].clone();
    dup.sig[0] ^= 0xff;
    s.sigs.push(dup);
    assert_eq!(
        verify_record(&s, 2, &TARGET, &GO_PUB, 999_999),
        Err(RecordError::BadAlg),
        "two Ed25519 signatures"
    );
}

#[test]
fn a_missing_ed25519_signature_is_missing_the_required_set() {
    // Version 1's required set is Ed25519 alone (§10.7), so an unknown algorithm alone is
    // not enough — it is ignored, but does not satisfy the requirement.
    let mut s = go_signed();
    s.sigs[0].alg = 99;
    assert_eq!(
        verify_record(&s, 2, &TARGET, &GO_PUB, 999_999),
        Err(RecordError::MissingRequired)
    );
}

#[test]
fn a_signature_that_is_not_sixty_four_bytes_is_refused() {
    let mut s = go_signed();
    s.sigs[0].sig.truncate(63);
    assert_eq!(
        verify_record(&s, 2, &TARGET, &GO_PUB, 999_999),
        Err(RecordError::BadSigLength(63))
    );
    assert_eq!(SIG_LEN, 64);
}

#[test]
fn a_signed_over_one_kib_is_measured_without_its_key() {
    // §10.7: "A `Signed` MUST NOT exceed 1 KiB (initial), counted over `body` and `sigs` as
    // §0's canonical serialisation writes them after decoding, without `key`."
    assert_eq!(MAX_SIGNED, 1024);

    // A body of 1000 bytes plus a 64-byte sig is 1075+ bytes measured: over the cap.
    let mut s = go_signed();
    s.body = vec![0u8; 1000];
    assert!(matches!(
        verify_record(&s, 2, &TARGET, &GO_PUB, 999_999),
        Err(RecordError::TooLarge(_))
    ));

    // Exactly at the cap passes the size check (it then fails on its signature, which is
    // the point: the size gate is what is being measured).
    let mut s = go_signed();
    s.body = vec![0u8; 900];
    let measured = s.measured_len();
    assert!(measured <= MAX_SIGNED, "measured {measured}");
    assert!(!matches!(
        verify_record(&s, 2, &TARGET, &GO_PUB, 999_999),
        Err(RecordError::TooLarge(_))
    ));

    // `key` is not counted: adding one does not change the measure.
    let mut s = go_signed();
    s.body = vec![0u8; 900];
    let before = s.measured_len();
    s.key = Some(0xffff_ffff);
    assert_eq!(s.measured_len(), before, "key is outside the measure");
}

#[test]
fn a_record_body_that_does_not_parse_is_rejected_before_the_signature() {
    // `body` must parse as a `Record` (§10.7's Form row).
    let mut s = go_signed();
    s.body = vec![0xff, 0xff];
    assert_eq!(
        verify_record(&s, 2, &TARGET, &GO_PUB, 999_999),
        Err(RecordError::BodyMalformed)
    );
}

#[test]
fn the_record_round_trips() {
    let r = Record {
        expires: 1_000_000,
        file: Some(vec![0x0a, 0x04, 1, 2, 3, 4]),
        note: None,
    };
    assert_eq!(Record::decode(&r.encode()), Ok(r));
    assert_eq!(
        body(),
        Record {
            expires: 1_000_000,
            ..Record::default()
        }
        .encode()
    );
}
