//! The three character substitutions the parser promises, and the exact hello bound.

use p2pwire_syncthing::{device_id_undashed, parse_device_id, write_hello_framing, BepError};

#[test]
fn a_confusable_character_is_corrected_to_the_one_it_looks_like() {
    // A device ID is routinely typed by hand from a screenshot, so the client accepts 0 for O,
    // 1 for I and 8 for B. Those three are the characters the parser rewrites; each one is
    // checked here, because a substitution that is not exercised is a substitution that can be
    // deleted without a test noticing.
    for (real, typed) in [("O", '0'), ("I", '1'), ("B", '8')] {
        let hash = [0x5au8; 32];
        let id = device_id_undashed(&hash);
        let Some(at) = id.find(real) else {
            // The alphabet gives 32 bytes of hash 56 characters to fill; if this hash happens
            // not to contain the letter, a different hash will.
            let mut found = None;
            for seed in 0u8..=255 {
                let h = [seed; 32];
                if let Some(i) = device_id_undashed(&h).find(real) {
                    found = Some((h, i));
                    break;
                }
            }
            let (h, i) = found.expect("some seed produces an ID containing {real}");
            let mut mangled = device_id_undashed(&h).into_bytes();
            mangled[i] = typed as u8;
            let mangled = String::from_utf8(mangled).unwrap();
            assert_eq!(
                parse_device_id(&mangled).unwrap(),
                h,
                "{real} typed as {typed}"
            );
            continue;
        };
        let mut mangled = id.into_bytes();
        mangled[at] = typed as u8;
        let mangled = String::from_utf8(mangled).unwrap();
        assert_eq!(
            parse_device_id(&mangled).unwrap(),
            hash,
            "{real} typed as {typed}"
        );
    }
}

#[test]
fn a_different_character_still_fails_its_check_character() {
    let hash = [0x5au8; 32];
    let mut mangled = device_id_undashed(&hash).into_bytes();
    // 'A' is not a confusable, so this is a real typo and the check character must catch it.
    mangled[0] = if mangled[0] == b'A' { b'C' } else { b'A' };
    let mangled = String::from_utf8(mangled).unwrap();
    assert!(matches!(
        parse_device_id(&mangled),
        Err(BepError::BadDeviceChecksum(_))
    ));
}

#[test]
fn a_hello_of_exactly_the_signed_bound_is_sent() {
    // The length is written as an int16 that syncthing reads signed, so i16::MAX is the largest
    // hello the framing can carry -- and it is carryable. A bound that refuses it is a bound
    // one byte too tight.
    let payload = vec![0u8; i16::MAX as usize];
    let mut out = Vec::new();
    write_hello_framing(&mut out, &payload).expect("32767 fits the framing");
    assert_eq!(&out[4..6], &(i16::MAX as u16).to_le_bytes());
    assert_eq!(out.len(), 6 + i16::MAX as usize);

    let mut too_long = Vec::new();
    assert!(matches!(
        write_hello_framing(&mut too_long, &vec![0u8; i16::MAX as usize + 1]),
        Err(BepError::HelloTooLong(_))
    ));
}
