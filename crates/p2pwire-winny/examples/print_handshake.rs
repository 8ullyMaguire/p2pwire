
use p2pwire_winny::handshake::{Hello, Linespeed, OpeningFlags};
fn main() {
    let h: String = Hello::new().encode().iter().map(|b| format!("{b:02x}")).collect();
    let l: String = Linespeed { bytes_per_sec: 384_000.0 }.encode().iter().map(|b| format!("{b:02x}")).collect();
    let f: String = OpeningFlags { link: 2, flag1: 1, flag2: 0, flag3: 1 }.encode().iter().map(|b| format!("{b:02x}")).collect();
    println!("hello={h} linespeed={l} flags={f}");
}
