//! The obfuscated filename field: `CKey::mf_CKey_0280` (`71/CKey.cpp`), and the
//! cifra it uses, `CRC4::{setupkey,crypter}` (`71/CRC4.cpp`).
//!
//! Despite the class name the cipher is **RC4**: a 256-byte identity permutation, a
//! Fisher-Yates shuffle driven by the repeating key material, and the usual PRGA. It is
//! not a CRC of any width. The known answer for key `Key` and text `Plaintext` is
//! `bbf316e8d940af0ad3`, which a CRC4 would not produce.
//!
//! The field is length-delimited by whatever record contains it, so the two-byte
//! checksum prefix is the only self-description. `mf_CKey_0280` is a single function
//! serving both directions, decided by that prefix: all-zero means "plaintext, encrypt
//! it", non-zero means "ciphertext, decrypt and verify".

use p2pwire_winny::filename::{self, CORRUPT_MARKER};

#[test]
fn the_cipher_is_rc4_not_a_four_bit_crc() {
    let mut rc4 = p2pwire_winny::Rc4::new(b"Key");
    let mut buf = b"Plaintext".to_vec();
    rc4.apply(&mut buf);
    let hex: String = buf.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, "bbf316e8d940af0ad3");
}

#[test]
fn an_encoded_name_is_two_checksum_bytes_a_ciphertext_and_a_nul() {
    let name = b"song.mp3";
    let sum: u16 = name.iter().map(|&b| b as u16).fold(0u16, |a, b| a.wrapping_add(b));
    let field = filename::encode(name, true);
    assert_eq!(field.len(), 2 + name.len() + 1);
    assert_eq!(u16::from_le_bytes([field[0], field[1]]), sum, "the checksum is little-endian");
    assert_eq!(field[field.len() - 1], 0, "the NUL terminator");
    assert_ne!(&field[2..2 + name.len()], name, "and the name itself is enciphered");
}

#[test]
fn the_key_is_the_low_byte_of_the_checksum_and_the_cipher_is_its_own_inverse() {
    let name = b"a name long enough to matter";
    let field = filename::encode(name, true);
    assert_eq!(filename::decode(&field, true).expect("decode"), name);
    // Decoding uses the stored low byte as the key, not a recomputed one: if the prefix
    // were wrong the check would fail and the '@' marker would appear.
    let mut wrong = field.clone();
    wrong[0] ^= 0x01;
    assert_eq!(filename::decode(&wrong, true).expect("decode"), vec![CORRUPT_MARKER]);
}

#[test]
fn one_changed_ciphertext_byte_yields_the_corruption_marker() {
    // `local_02[0]='@'; local_02[1]=0; local_02[2]='@'; local_02[3]=0;`
    let mut field = filename::encode(b"payload.txt", true);
    let at = 2 + 3;
    field[at] ^= 0x40;
    assert_eq!(filename::decode(&field, true).expect("decode"), vec![b'@']);
}

#[test]
fn the_bare_form_is_the_ciphertext_and_a_nul() {
    // `memcpy(arg_0, local_02+2, m_int_lenOriginalFilename_+1);` — the `arg_1` false arm,
    // which is what the query body's filename field uses.
    let name = b"song.mp3";
    let with = filename::encode(name, true);
    let bare = filename::encode(name, false);
    assert_eq!(bare.len(), name.len() + 1);
    assert_eq!(&bare[..name.len()], &with[2..2 + name.len()]);
    // And it cannot be read back: the key is the low byte of the plaintext sum, which a
    // bare field does not carry. `mf_CKey_0280`'s bare arm is write-only for the same
    // reason — it copies from a buffer that is already deciphered.
    assert!(matches!(
        filename::decode(&bare, false),
        Err(p2pwire_winny::WinnyError::UnkeyedField)
    ));
}

#[test]
fn a_name_whose_sum_is_zero_cannot_round_trip_and_the_artefact_agrees() {
    // Branch A of `mf_CKey_0280` fires when the prefix is 00 00 — it assumes plaintext
    // and encrypts. A name whose 16-bit sum is zero therefore encodes to a zero prefix,
    // and every later read re-encrypts instead of decrypting. The crate reproduces that
    // rather than papering over it, so the failure is visible at the point it happens.
    let name = [0u8, 0u8];
    let field = filename::encode(&name, true);
    assert_eq!(&field[..2], &[0, 0], "the checksum is zero, so the prefix says 'plaintext'");
    let back = filename::decode(&field, true).expect("decode");
    assert_ne!(back, name.to_vec(), "the artefact's own decoder cannot recover it");
    assert_eq!(filename::decode(&field, true).expect("decode"), back, "and the failing path is deterministic");
}

#[test]
fn an_empty_name_is_zero_checksum_and_no_ciphertext() {
    let field = filename::encode(b"", true);
    assert_eq!(field, vec![0, 0, 0]);
    assert_eq!(filename::decode(&field, true).expect("decode"), Vec::<u8>::new());
}

#[test]
fn a_field_shorter_than_its_prefix_and_nul_is_refused() {
    for field in [vec![], vec![0u8], vec![0u8, 0u8]] {
        assert!(
            filename::decode(&field, true).is_err(),
            "a {}-byte field has no room for a prefix and a NUL",
            field.len()
        );
    }
}

#[test]
fn known_answers_from_the_transcription() {
    // A second implementation of `CRC4` + `mf_CKey_0280`
    // (`scratch/winny_filename.py`) agrees with these byte for byte. Without a fixed
    // vector every other test here is self-consistent: a key that is wrong but wrong
    // symmetrically round-trips perfectly.
    let cases: &[(&[u8], bool, &str)] = &[
        (b"song.mp3", true, "f502beb88f9379639acd00"),
        (b"song.mp3", false, "beb88f9379639acd00"),
        (b"a name long enough to matter", true, "480a484a585c82348fa27b4f3bde86e39f0c774a9d92f3629639de8d42cc00"),
        ("日本.txt".as_bytes(), true, "de053d81a6d58cc0089c6fff00"),
        (b"zz", true, "f400331100"),
        (b"", true, "000000"),
    ];
    for (name, with_checksum, want) in cases {
        let got: String = filename::encode(name, *with_checksum)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(&got, want, "encoding {:?} with_checksum={with_checksum}", String::from_utf8_lossy(name));
    }
}

#[test]
fn the_checksum_is_compared_as_sixteen_bits_not_as_its_low_byte() {
    // The key is the prefix's low byte, so a check that compared only that byte would
    // accept any name whose sum happened to share it — one in 256 corruptions. The
    // comparison is `(local_01 & 0x0000FFFF) == *(unsigned short *)local_02`.
    let mut field = filename::encode(b"song.mp3", true).clone();
    let stored = u16::from_le_bytes([field[0], field[1]]);
    assert_eq!(stored, 757);
    // A two-byte name whose sum is 501: the same low byte (0xF5), a different sum.
    let impostor = [250u8, 251u8];
    assert_eq!(filename::checksum(&impostor) & 0xFF, stored & 0xFF);
    assert_ne!(filename::checksum(&impostor), stored);
    filename::cipher(&mut impostor.clone(), stored as u8);
    let mut body = impostor.to_vec();
    filename::cipher(&mut body, stored as u8);
    field.truncate(2);
    field.extend_from_slice(&body);
    field.push(0);
    assert_eq!(
        filename::decode(&field, true).expect("decode"),
        vec![CORRUPT_MARKER],
        "a low-byte-only comparison would have returned the impostor"
    );
}

#[test]
fn a_zero_prefix_makes_the_decoder_encipher_and_that_is_reproduced_not_repaired() {
    // Branch A: `stored == 0`, so the artefact assumes the field is already plaintext and
    // enciphers it, returning the ciphertext as if it were the name. Reproduced deliberately —
    // a mutation that removes the encipher must fail here.
    let plain = b"abc".to_vec();
    let mut field = vec![0u8, 0u8];
    field.extend_from_slice(&plain);
    field.push(0); // the field's NUL terminator, which `decode` subtracts
    let got = p2pwire_winny::filename::decode(&field, true).expect("decodes");

    // It is not the plaintext back.
    assert_ne!(got, plain, "the zero-prefix branch does not return the plaintext");

    // It is exactly the plaintext enciphered under its own low checksum byte.
    let mut want = plain.clone();
    let sum = p2pwire_winny::filename::checksum(&plain);
    p2pwire_winny::filename::cipher(&mut want, sum as u8);
    assert_eq!(got, want);
}
