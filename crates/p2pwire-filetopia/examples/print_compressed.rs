//! A deflated packet this crate writes, for the client's reader to inflate.
use p2pwire_filetopia::header::HeaderType;
use p2pwire_filetopia::session::Session;

fn main() {
    let mut s = Session::for_peer("10.0.0.5", "10.0.0.9").expect("session");
    let body = vec![b'n'; 120];
    let w = s.write(HeaderType::Group, &body).expect("write");
    let hex: String = w.iter().map(|b| format!("{b:02x}")).collect();
    println!("group\t{}\t{}", body.len(), hex);
}
