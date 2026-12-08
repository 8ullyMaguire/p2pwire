
use p2pwire_winny::hashverdict::{HashVerdict, TAG_ANSWER};
fn main() {
    let v = HashVerdict { hash: [0x3C; 16], verdict: 1 };
    let hex: String = v.encode(TAG_ANSWER).iter().map(|b| format!("{b:02x}")).collect();
    println!("reply len={} hex={}", v.encode(TAG_ANSWER).len(), hex);
    let miss = HashVerdict { hash: [0x3C; 16], verdict: 0 };
    let m = miss.encode(TAG_ANSWER);
    println!("miss verdict={:02x}{:02x}{:02x}{:02x}", m[17], m[18], m[19], m[20]);
}
