
use p2pwire_winny::{masked_addr, HostEntry, KeyEntry, Query};
fn main() {
    let q = Query {
        lead: p2pwire_winny::QUERY_TAG, unk02: true, unk01: false, unk03: true, bbs: false,
        unk2: 0x0A0B0C0D, filename: b"a query string".to_vec(), unk1: *b"abcdefghijk",
        hosts: vec![HostEntry { addr: [1, 2, 3, 4], unk: 0xBEEF }],
        keys: vec![KeyEntry {
            addr1: masked_addr([192, 168, 1, 9]), port1: 8080,
            addr2: masked_addr([10, 0, 0, 7]), port2: 0,
            unk0: 0x01020304, hash: [0xAB; 16], filename: b"some file.mp3".to_vec(),
            unk1: *b"11bytesokay", unk2: b"short".to_vec(),
            unk10: 1500, unk11: 0x98765432, time: 1_700_000_000, flag002: true, flag12: 0, indirect: false,
        }],
    };
    let wire = q.encode();
    let hex: String = wire.iter().map(|b| format!("{b:02x}")).collect();
    println!("{hex}");
}
