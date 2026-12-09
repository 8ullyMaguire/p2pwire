//! Which bit announces which sub-message, read from the wire rather than from a round trip alone.

use p2pwire_hypercore::flag;
use p2pwire_hypercore::{Request, RequestSeek, RequestUpgrade};

fn bare() -> Request {
    Request {
        id: 7,
        fork: 0,
        block: None,
        hash: None,
        seek: None,
        upgrade: None,
        manifest: false,
        priority: 0,
    }
}

#[test]
fn a_seek_is_announced_by_its_own_bit() {
    let mut r = bare();
    r.seek = Some(RequestSeek {
        bytes: 1024,
        padding: 3,
    });
    let bytes = r.encode();
    assert_eq!(bytes[0], flag::SEEK as u8, "the flags byte");
    let (back, used) = Request::parse(&bytes).expect("parses");
    assert_eq!(used, bytes.len());
    assert_eq!(back.seek, r.seek);
    assert_eq!(back.upgrade, None, "no upgrade was flagged");
}

#[test]
fn an_upgrade_is_announced_by_its_own_bit() {
    let mut r = bare();
    r.upgrade = Some(RequestUpgrade {
        start: 5,
        length: 9,
    });
    let bytes = r.encode();
    assert_eq!(bytes[0], flag::UPGRADE as u8, "the flags byte");
    let (back, used) = Request::parse(&bytes).expect("parses");
    assert_eq!(used, bytes.len());
    assert_eq!(back.upgrade, r.upgrade);
    assert_eq!(back.seek, None, "an upgrade is not a seek");
}

#[test]
fn both_sub_messages_together_keep_their_order() {
    let mut r = bare();
    r.seek = Some(RequestSeek {
        bytes: 1024,
        padding: 3,
    });
    r.upgrade = Some(RequestUpgrade {
        start: 5,
        length: 9,
    });
    let bytes = r.encode();
    assert_eq!(bytes[0], (flag::SEEK | flag::UPGRADE) as u8);
    let (back, used) = Request::parse(&bytes).expect("parses");
    assert_eq!(used, bytes.len());
    assert_eq!(back.seek, r.seek);
    assert_eq!(back.upgrade, r.upgrade);
}
