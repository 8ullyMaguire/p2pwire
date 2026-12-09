//! §10.7's Checks table, rows Content/Size/Keyword, at every boundary the row names.
//!
//! Each cap is asserted at `max` (accepted) and `max + 1` (refused), because a cap tested
//! only from one side moves with the check and proves nothing.

use p2pwire_ed3k::checks::{
    check_record, CheckError, Note, MAX_CODEC_TAG, MAX_NOTE_NICK, MAX_NOTE_TEXT, MAX_RATING,
    MAX_TAG,
};
use p2pwire_ed3k::kad::{keyword_targets_at, keywords};
use p2pwire_ed3k::kadmsg::Kind;
use p2pwire_ed3k::peer::FileInfo;
use p2pwire_ed3k::record::Record;

fn info(name: &str) -> FileInfo {
    FileInfo {
        name: name.to_owned(),
        root: vec![0xab; 32],
        ..FileInfo::default()
    }
}

fn keyword_record(name: &str) -> (Record, [u8; 16], u8) {
    let f = info(name);
    let level = 1u8;
    let target = keyword_targets_at(name, level)[0];
    (
        Record {
            expires: 1_000_000,
            file: Some(f.encode()),
            note: None,
        },
        target,
        level,
    )
}

#[test]
fn the_caps_are_the_specs_numbers() {
    // §10.7 Size row and the reference table both give these.
    assert_eq!(MAX_TAG, 128);
    assert_eq!(MAX_CODEC_TAG, 32);
    assert_eq!(MAX_NOTE_TEXT, 512);
    assert_eq!(MAX_NOTE_NICK, 64);
    assert_eq!(MAX_RATING, 5);
}

#[test]
fn a_keyword_record_needs_a_file_and_no_note() {
    let (ok, target, level) = keyword_record("The.Big_Sleep (1946) [1080p].mkv");
    assert_eq!(check_record(Kind::Keyword, &ok, &target, level), Ok(()));

    let no_file = Record {
        expires: 1_000_000,
        file: None,
        note: None,
    };
    assert_eq!(
        check_record(Kind::Keyword, &no_file, &target, level),
        Err(CheckError::Content {
            kind: Kind::Keyword,
            has_file: false,
            has_note: false
        })
    );

    let both = Record {
        expires: 1_000_000,
        file: ok.file.clone(),
        note: Some(Note::default().encode()),
    };
    assert_eq!(
        check_record(Kind::Keyword, &both, &target, level),
        Err(CheckError::Content {
            kind: Kind::Keyword,
            has_file: true,
            has_note: true
        }),
        "no other of Record fields 1-3"
    );
}

#[test]
fn a_note_record_needs_a_note_and_no_file() {
    let (kw, target, level) = keyword_record("song.mp3");
    let note = Record {
        expires: 1_000_000,
        file: None,
        note: Some(
            Note {
                rating: 4,
                text: "good".to_owned(),
                nick: "alvaro".to_owned(),
            }
            .encode(),
        ),
    };
    assert_eq!(check_record(Kind::Note, &note, &target, level), Ok(()));

    let with_file = Record {
        expires: 1_000_000,
        file: kw.file.clone(),
        note: note.note.clone(),
    };
    assert_eq!(
        check_record(Kind::Note, &with_file, &target, level),
        Err(CheckError::Content {
            kind: Kind::Note,
            has_file: true,
            has_note: true
        })
    );
}

#[test]
fn the_name_is_one_to_two_hundred_and_fifty_five_bytes() {
    // §10.7: "`file.name` 1 to 255 bytes UTF-8".
    let level = 1u8;
    for (name, want_ok) in [
        ("a.mkv".to_owned(), true),
        ("a".repeat(255), true),
        ("a".repeat(256), false),
        (String::new(), false),
    ] {
        let f = info(&name);
        let rec = Record {
            expires: 1_000_000,
            file: Some(f.encode()),
            note: None,
        };
        let target = keyword_targets_at(&name, level).first().copied();
        let Some(target) = target else {
            // An empty name has no keywords at all, so the record cannot name a target:
            // either refusal is correct, and it must be one of them.
            assert!(
                check_record(Kind::Keyword, &rec, &[0u8; 16], level).is_err(),
                "an empty name cannot pass"
            );
            continue;
        };
        let got = check_record(Kind::Keyword, &rec, &target, level);
        assert_eq!(got.is_ok(), want_ok, "name of {} bytes: {got:?}", name.len());
    }
}

#[test]
fn a_root_is_thirty_two_bytes_and_ed2k_is_empty_or_sixteen() {
    // §10.7 Size row, with §7 giving the root's length and §7.4 the eD2K hash's.
    let name = "The.Big_Sleep.mkv";
    let level = 1u8;
    let target = keyword_targets_at(name, level)[0];

    let mut f = info(name);
    f.root = vec![0xab; 31];
    let rec = Record {
        expires: 1_000_000,
        file: Some(f.encode()),
        note: None,
    };
    assert_eq!(
        check_record(Kind::Keyword, &rec, &target, level),
        Err(CheckError::RootLen(31))
    );

    let mut f = info(name);
    f.ed2k = vec![0u8; 15];
    let rec = Record {
        expires: 1_000_000,
        file: Some(f.encode()),
        note: None,
    };
    assert_eq!(
        check_record(Kind::Keyword, &rec, &target, level),
        Err(CheckError::Ed2kLen(15))
    );

    // Empty is allowed: the alias is optional (§7.4).
    let f = info(name);
    assert!(f.ed2k.is_empty());
    let rec = Record {
        expires: 1_000_000,
        file: Some(f.encode()),
        note: None,
    };
    assert_eq!(check_record(Kind::Keyword, &rec, &target, level), Ok(()));

    // Sixteen is allowed.
    let mut f = info(name);
    f.ed2k = vec![0u8; 16];
    let rec = Record {
        expires: 1_000_000,
        file: Some(f.encode()),
        note: None,
    };
    assert_eq!(check_record(Kind::Keyword, &rec, &target, level), Ok(()));
}

#[test]
fn the_media_tags_cap_at_128_and_the_codec_at_32() {
    let name = "The.Big_Sleep.mkv";
    let level = 1u8;
    let target = keyword_targets_at(name, level)[0];

    let mut f = info(name);
    f.artist = "a".repeat(128);
    f.album = "b".repeat(128);
    f.title = "c".repeat(128);
    f.codec = "d".repeat(32);
    let rec = Record {
        expires: 1_000_000,
        file: Some(f.encode()),
        note: None,
    };
    assert_eq!(
        check_record(Kind::Keyword, &rec, &target, level),
        Ok(()),
        "all four at their cap"
    );

    for (field, target_tag) in [("artist", 1u8), ("album", 2), ("title", 3), ("codec", 4)] {
        let mut f = info(name);
        match field {
            "artist" => f.artist = "a".repeat(129),
            "album" => f.album = "b".repeat(129),
            "title" => f.title = "c".repeat(129),
            _ => f.codec = "d".repeat(33),
        }
        let rec = Record {
            expires: 1_000_000,
            file: Some(f.encode()),
            note: None,
        };
        let want_max = if field == "codec" { 32 } else { 128 };
        match check_record(Kind::Keyword, &rec, &target, level) {
            Err(CheckError::TagLen { field: got, len, max }) => {
                assert_eq!(got, field, "tag {target_tag}");
                assert_eq!(len, want_max + 1);
                assert_eq!(max, want_max);
            }
            other => panic!("{field} over its cap gave {other:?}"),
        }
    }
}

#[test]
fn the_note_rating_is_zero_to_five() {
    let target = keyword_targets_at("song.mp3", 1)[0];
    for (rating, ok) in [(0u32, true), (1, true), (5, true), (6, false), (u32::MAX, false)] {
        let rec = Record {
            expires: 1_000_000,
            file: None,
            note: Some(
                Note {
                    rating,
                    text: String::new(),
                    nick: String::new(),
                }
                .encode(),
            ),
        };
        let got = check_record(Kind::Note, &rec, &target, 1);
        assert_eq!(got.is_ok(), ok, "rating {rating}: {got:?}");
    }
}

#[test]
fn the_note_text_and_nick_caps() {
    for (text_len, ok) in [(512usize, true), (513, false)] {
        let n = Note {
            rating: 3,
            text: "x".repeat(text_len),
            nick: String::new(),
        };
        assert_eq!(Note::decode(&n.encode()).is_ok(), ok, "text {text_len}");
    }
    for (nick_len, ok) in [(64usize, true), (65, false)] {
        let n = Note {
            rating: 3,
            text: String::new(),
            nick: "y".repeat(nick_len),
        };
        assert_eq!(Note::decode(&n.encode()).is_ok(), ok, "nick {nick_len}");
    }
}

#[test]
fn the_keyword_row_requires_the_target_to_be_one_of_the_names_keywords() {
    // §10.7: "one keyword of `file.name` (§10.1) gives the request's target at its `level`".
    let name = "The.Big_Sleep (1946) [1080p].mkv";
    let (rec, target, level) = keyword_record(name);
    assert_eq!(check_record(Kind::Keyword, &rec, &target, level), Ok(()));

    // The same record under a target that no keyword of this name produces.
    let foreign = keyword_targets_at("another file entirely.avi", level)[0];
    assert_eq!(
        check_record(Kind::Keyword, &rec, &foreign, level),
        Err(CheckError::NotAKeywordOf)
    );

    // And at the wrong level: §10.1's targets are level-dependent.
    let other_level = keyword_targets_at(name, 2)[0];
    assert_ne!(other_level, target, "levels 1 and 2 differ");
    assert_eq!(
        check_record(Kind::Keyword, &rec, &other_level, 2),
        Ok(()),
        "the level-2 target is a keyword of the name at level 2"
    );
    assert_eq!(
        check_record(Kind::Keyword, &rec, &other_level, level),
        Err(CheckError::NotAKeywordOf),
        "the level-2 target is not a keyword target at level 1"
    );
}

#[test]
fn every_keyword_of_a_name_is_accepted_not_just_the_first() {
    // A record may be published under any keyword of its name, so all of them pass.
    let name = "The.Big_Sleep (1946) [1080p].mkv";
    let (rec, _, level) = keyword_record(name);
    let targets = keyword_targets_at(name, level);
    assert!(targets.len() > 1, "the name has several keywords");
    let count = targets.len();
    for t in targets {
        assert_eq!(
            check_record(Kind::Keyword, &rec, &t, level),
            Ok(()),
            "keyword {}",
            hex::encode(&t[..4])
        );
    }
    assert_eq!(keywords(name).len(), count);
}

#[test]
fn a_note_round_trips_with_all_three_fields() {
    let n = Note {
        rating: 5,
        text: "Ça-va ÉTÉ".to_owned(),
        nick: "alvaro".to_owned(),
    };
    assert_eq!(Note::decode(&n.encode()), Ok(n.clone()));
    assert_eq!(
        hex::encode(Note { rating: 0, text: String::new(), nick: String::new() }.encode()),
        "",
        "all-default writes nothing"
    );
}
