
use p2pwire_gnutella2::{Khl, Packet};
fn main() {
    let mut nh = Packet::new("NH").child(Packet::with_payload("V", b"TEST\x00".to_vec()));
    nh.payload = { let mut b = vec![192u8, 0, 2, 7]; b.extend_from_slice(&6346u16.to_be_bytes()); b };
    println!("NH children={:?} payload={:02x?}", nh.children.len(), nh.payload);
    let bytes = Packet::new("KHL").child(nh).encode().unwrap();
    println!("wire={:02x?}", bytes);
    let (p, _) = Packet::parse(&bytes, false).unwrap();
    println!("parsed children:");
    for c in &p.children { println!("  name={:?} payload={:02x?} kids={}", String::from_utf8_lossy(&c.name), c.payload, c.children.len()); }
    println!("decoded={:?}", Khl::from_packet(&p));
}
