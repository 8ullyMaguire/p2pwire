
use p2pwire_winny::rendezvous::{Rendezvous, TAG_GRANT, TAG_REQUEST};
fn main() {
    let r = Rendezvous { addr: [203, 0, 113, 7], port: 0x1F40 };
    let hex = |v: Vec<u8>| v.iter().map(|b| format!("{b:02x}")).collect::<String>();
    println!("grant={} req={}", hex(r.encode(TAG_GRANT)), hex(r.encode(TAG_REQUEST)));
}
