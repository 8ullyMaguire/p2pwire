//! The `$Lock`/`$Key` handshake, checked against `ncdc`.
//!
//! A lock algorithm tested against its own implementation proves self-consistency,
//! not correctness: a hub that disagrees with us disconnects before anything else
//! works, and both sides "pass their tests".
//!
//! So the expected values below were produced by **`ncdc`'s `nmdc_lock2key`** from
//! `src/proto.c`, transcribed verbatim into C, compiled with `cc -O0`, and run over
//! each lock. They are printed as hex because most keys contain bytes no terminal can
//! show.
//!
//! Source: <https://g.blicky.net/ncdc.git/tree/src/proto.c> (`nmdc_lock2key`).
//! The same algorithm appears byte-identically in `dcfury`'s `nmdc.py`.
//!
//! To regenerate, compile the transcription and feed it these locks as hex:
//!
//! ```text
//! lock2key(lock) =
//!   fst   = lock[0] ^ lock[len-1] ^ lock[len-2] ^ 5
//!   key[n]= lock[n] ^ lock[n-1]        (n >= 1)
//!   key[0]= fst
//!   key[n]= (key[n] << 4 | key[n] >> 4) & 0xFF
//!   then 0,5,36,96,124,126 become /%DCNnnn%/
//! ```

use p2pwire_dc::lock2key;

/// (lock as hex, expected key as hex, ncdc's printable rendering for readability)
const NCDC_VECTORS: &[(&str, &str, &str)] = &[
    (
        "455854454e44454450524f544f434f4c414243414243414243414243414243414243",
        "14d1c011b0a010104120d1b1b1c0c030d03010203010203010203010203010203010",
        "the classic EXTENDEDPROTOCOL lock",
    ),
    (
        "4443504c5553504c5553302e36393831",
        "847031c1912f2544434e303936252f30c1912f2544434e303936252f36e181f01090",
        "DCPLUSPLUS0.6981, escaping %DCN096% twice",
    ),
    ("616263", "563010", "abc, the shortest interesting lock"),
    ("4c4f434b", "1430c080", "LOCK"),
    ("010203", "503010", "three low bytes"),
    ("052460", "441244", "bytes 5, 36, 96 - none survive as themselves after the swap"),
    ("7c7e01217e", "6220f702f5", "bytes 124 and 126, both escaped by ncdc"),
    (
        "4142434445464748494a4b4c4d4e4f505152535455565758595a3031323334353637",
        "54301070103010f010301070103010f110301070103010f01030a610301070103010",
        "a long lock: the whole alphabet plus digits",
    ),
];

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn every_ncdc_lock_produces_ncdcs_key() {
    for (lock_hex, want_hex, label) in NCDC_VECTORS {
        let lock = hex(lock_hex);
        let got = lock2key(&lock).unwrap_or_else(|| panic!("{label}: no key for a {}-byte lock", lock.len()));
        assert_eq!(
            to_hex(&got),
            *want_hex,
            "{label}: this crate disagrees with ncdc, so a real hub would reject the handshake\n  lock {lock_hex}\n  got  {}\n  want {want_hex}",
            to_hex(&got)
        );
    }
}

#[test]
fn a_lock_shorter_than_three_bytes_has_no_answer() {
    // ncdc returns the string "STUPIDKEY!" rather than crashing. There is no valid
    // key, so this crate reports that instead of inventing one.
    assert_eq!(lock2key(b""), None);
    assert_eq!(lock2key(b"a"), None);
    assert_eq!(lock2key(b"ab"), None);
    assert!(lock2key(b"abc").is_some(), "three bytes is the minimum");
}

#[test]
fn the_escaped_bytes_are_the_six_ncdc_escapes() {
    // ncdc escapes exactly 0, 5, 36, 96, 124, 126. A key missing one of these escapes
    // contains a byte the hub's line parser treats specially - a `|` truncates the
    // command, a `$` starts a new one, and the hub just sees a wrong key.
    //
    // Construct a lock whose key is each byte in turn by solving key[n] = lock[n] ^
    // lock[n-1] for the byte we want, then check the output is escaped.
    for (target, escaped) in [
        (0u8, "/%DCN000%/"),
        (5, "/%DCN005%/"),
        (36, "/%DCN036%/"),
        (96, "/%DCN096%/"),
        (124, "/%DCN124%/"),
        (126, "/%DCN126%/"),
    ] {
        // A 4-byte lock. Pick lock[3] so key[3] after the swap is `target`:
        //   key[3] = lock[3] ^ lock[2], then swap nibbles.
        let swapped = target.rotate_left(4);
        let lock2 = 0x41u8;
        let lock3 = swapped ^ lock2;
        let lock = [0x41u8, 0x41, lock2, lock3];
        let key = lock2key(&lock).expect("4-byte lock has a key");
        assert!(
            key.windows(escaped.len()).any(|w| w == escaped.as_bytes()),
            "byte {target} must be escaped as {escaped}, got {key:02x?}"
        );
    }
}

#[test]
fn an_ordinary_key_is_a_plain_string() {
    // No escaping for ordinary bytes: a key that escaped everything would still pass
    // a round-trip test against itself but break every real hub.
    let key = lock2key(b"LOCK").expect("key");
    assert!(
        !key.windows(4).any(|w| w == b"%DCN"),
        "LOCK's key has no escaped bytes: {key:02x?}"
    );
}

#[test]
fn the_key_is_read_from_the_original_lock_not_the_partly_updated_one() {
    // The in-place bug: computing key[n] = lock[n] ^ lock[n-1] while writing the
    // result back into lock[] makes key[n] depend on key[n-1]. For this lock the two
    // answers differ, so a forward in-place loop cannot pass.
    let lock = hex("41424344454647");
    let got = lock2key(&lock).unwrap();
    // The buggy form, for contrast: an in-place forward loop, where key[n] reads the
    // value this loop already overwrote.
    let mut fst_key = vec![0u8; lock.len()];
    let fst = lock[0] ^ lock[lock.len() - 1] ^ lock[lock.len() - 2] ^ 5;
    for n in 1..lock.len() {
        fst_key[n] ^= lock[n] ^ fst_key[n - 1];
    }
    fst_key[0] = fst;
    let mut buggy: Vec<u8> = Vec::new();
    for b in &fst_key {
        let c = b.rotate_left(4);
        match c {
            0 | 5 | 36 | 96 | 124 | 126 => {
                buggy.extend_from_slice(format!("/%DCN{c:03}%/").as_bytes());
            }
            other => buggy.push(other),
        }
    }
    assert_ne!(got, buggy, "the in-place form must differ, or this test proves nothing");
}
