
use p2pwire_gnutella2::{Hub, Khl};
fn main() {
    let k = Khl {
        hubs: vec![
            Hub { neighbour: true, addr: [192, 0, 2, 7], port: 6346, leafs: Some(12), leaf_limit: Some(50), vendor: Some("AB".into()), key: None, seen: None },
            Hub { neighbour: false, addr: [10, 0, 0, 5], port: 5000, leafs: Some(3), leaf_limit: None, vendor: None, key: Some(0x11223344), seen: Some(1700000000) },
        ],
        timestamp: Some(1700000123),
        your_ip: None,
    };
    for b in k.to_packet().unwrap().encode().unwrap() { print!("{b:02x}"); }
    println!();
}
