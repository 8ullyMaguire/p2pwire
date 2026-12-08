
use p2pwire_gnutella2::Haw;
fn main() {
    let mut guid = [0u8; 16];
    for (i, b) in guid.iter_mut().enumerate() { *b = 0x10 + i as u8; }
    let h = Haw { addr: [192,0,2,7], port: 6346, leafs: Some(4), vendor: Some("TEST".into()), ttl: 100, hops: 0, guid };
    for b in h.to_packet().unwrap().encode().unwrap() { print!("{b:02x}"); }
    println!();
}
