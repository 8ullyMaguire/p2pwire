
use p2pwire_winny::cacheblock::{CacheBlock, Header};
fn hdr(port_zero: bool) -> Header {
    Header {
        md5: Some([0x11, 0x22, 0x33, 0x44]), counter: 0,
        unk13: 0x0001_0004, unk204: 0x9876_5432, time: 1_700_000_000,
        hash: [0xA5; 16], nazo2: *b"11bytesnazo",
        len_b60: 7, port_zero, len_b62: 7, flag302: false,
    }
}
fn main() {
    let a = CacheBlock {
        header: hdr(true), filler: [0u8; 16],
        name: b"song.mp3".to_vec(), name_extension: None, avail: vec![1, 0, 1],
    };
    let b = CacheBlock {
        header: hdr(false), filler: [0u8; 16],
        name: b"song.mp3".to_vec(),
        name_extension: Some((*b"extcharsstu", 0x1234_5678)), avail: vec![1, 0],
    };
    for w in [a.encode(), b.encode()] {
        let hex: String = w.iter().map(|x| format!("{x:02x}")).collect();
        println!("{hex}");
    }
}
