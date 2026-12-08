
use p2pwire_winny::keyannounce::KeyAnnounce;
fn main() {
    let a = KeyAnnounce { unk32: 0x1234_5678, unk31: 0, unk30: 32, hash: [0x5A; 16], unk13: 0x0001_0004 };
    let hex: String = a.encode().iter().map(|b| format!("{b:02x}")).collect();
    println!("{hex}");
}
