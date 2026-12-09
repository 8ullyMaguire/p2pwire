//! A packet keyed by the client's own derivation: own address 10.0.0.5, peer 10.0.0.9.
use p2pwire_filetopia::header::HeaderType;
use p2pwire_filetopia::session::Session;

fn main() {
    let mut s = Session::for_peer("10.0.0.5", "10.0.0.9").expect("session");
    let w = s.write(HeaderType::ReqSmall, b"keyed by the addresses").expect("write");
    let hex: String = w.iter().map(|b| format!("{b:02x}")).collect();
    println!("derived\t18\t{hex}");
    println!("# send key = {:?}", String::from_utf8_lossy(b"10.0.0.5"));
}
