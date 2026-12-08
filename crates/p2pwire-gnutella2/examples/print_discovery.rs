
use p2pwire_gnutella2::{Hub, Khl};
fn main() {
    let k = Khl {
        hubs: vec![Hub { neighbour: false, addr: [203, 0, 113, 9], port: 6346, leafs: None, leaf_limit: None,
                         vendor: Some("TEST".into()), key: None, seen: Some(1700000000) }],
        timestamp: None,
        your_ip: Some([198, 51, 100, 77]),
    };
    let p = k.to_packet().unwrap();
    for c in &p.children { for b in c.encode().unwrap() { print!("{b:02x}"); } println!(); }
}
