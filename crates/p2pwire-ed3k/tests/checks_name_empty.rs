//! The empty-name case, tested at the rule rather than through `check_record`.
//!
//! §10.7's Size row starts "`file.name` 1 to 255 bytes UTF-8" — the lower bound is a real
//! check. Reaching it through `check_record` hides it: an empty name has no keywords, so the
//! Keyword row rejects the record anyway and the Size row's lower bound never decides
//! anything. The mutant that deleted `name == 0` therefore survived.

use p2pwire_ed3k::checks::{check_file_sizes, CheckError};
use p2pwire_ed3k::peer::FileInfo;

#[test]
fn a_file_name_must_not_be_empty() {
    let f = FileInfo {
        name: String::new(),
        root: vec![0xab; 32],
        ..FileInfo::default()
    };
    assert_eq!(check_file_sizes(&f), Err(CheckError::NameLen(0)));

    // One byte is the smallest legal name.
    let f = FileInfo {
        name: "a".to_owned(),
        root: vec![0xab; 32],
        ..FileInfo::default()
    };
    assert_eq!(check_file_sizes(&f), Ok(()));
}
