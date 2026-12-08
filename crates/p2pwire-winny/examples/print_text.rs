
use p2pwire_winny::text::Text;
fn main() {
    let t = Text { body: b"hello".to_vec() };
    let w = t.encode();
    let hex: String = w.iter().map(|b| format!("{b:02x}")).collect();
    println!("len={} hex={hex}", w.len() - 1);
}
