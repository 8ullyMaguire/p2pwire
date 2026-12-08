
use p2pwire_winny::querybroadcast::{QueryBroadcast, TAG_QUERY};
fn main() {
    let q = QueryBroadcast { name: b"first".to_vec(), name2: b"second".to_vec(), word: 7 };
    let h: String = q.encode(TAG_QUERY).expect("encode").iter().map(|b| format!("{b:02x}")).collect();
    println!("len=277 hex={h}");
}
