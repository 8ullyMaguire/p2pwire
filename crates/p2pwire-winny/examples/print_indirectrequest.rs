
use p2pwire_winny::indirectrequest::IndirectRequest;
fn main() {
    let b = IndirectRequest { address: [192, 168, 1, 9], port: 8080, hash: [0x33; 16], name: b"song.mp3".to_vec() };
    let w = b.encode().unwrap();
    let h: String = w.iter().map(|x| format!("{x:02x}")).collect();
    println!("len={}\nhex={h}", w.len());
}
