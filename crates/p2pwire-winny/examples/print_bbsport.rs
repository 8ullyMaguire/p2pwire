
use p2pwire_winny::bbsport::BbsPort;
fn main() {
    let w = BbsPort { port: 0x1F40 }.encode();
    let h: String = w.iter().map(|b| format!("{b:02x}")).collect();
    println!("len={} hex={h}", w.len());
}
