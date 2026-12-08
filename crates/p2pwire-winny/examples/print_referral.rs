
use p2pwire_winny::referral::Referral;
fn main() {
    let r = Referral {
        addr: [198, 51, 100, 9], port: 6346, bbs_port: 0, is_bbs_node: 0,
        linespeed: 384_000,
        cluster: [b"alpha".to_vec(), Vec::new(), b"gamma".to_vec()],
    };
    let w = r.encode().expect("encode");
    let h: String = w.iter().map(|b| format!("{b:02x}")).collect();
    println!("len={} hex={h}", w.len());
}
