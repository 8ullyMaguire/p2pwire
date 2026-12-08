
use p2pwire_winny::selfintroduction::SelfIntroduction;
fn main() {
    let s = SelfIntroduction {
        addr: [203, 0, 113, 7], port: 0x1F40,
        ddns: b"node.example.org".to_vec(),
        cluster: [b"one".to_vec(), Vec::new(), b"three".to_vec()],
    };
    let w = s.encode().expect("encode");
    let h: String = w.iter().map(|b| format!("{b:02x}")).collect();
    println!("len={} hex={h}", w.len());
}
