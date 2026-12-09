//! Print packets a Session produces, for the client's own reader to consume.
use p2pwire_filetopia::header::HeaderType;
use p2pwire_filetopia::session::Session;

fn main() {
    let key = b"0123456789abcdef";
    let mut s = Session::new(key).expect("session");
    let mut out = String::new();
    for (name, kind, body) in [
        ("one", HeaderType::ReqSmall, &b"hello from the session"[..]),
        ("two", HeaderType::ReqSmall, &b"second packet, same stream"[..]),
    ] {
        let w = s.write(kind, body).expect("write");
        let hex: String = w.iter().map(|b| format!("{b:02x}")).collect();
        out.push_str(&format!("{name}\t{}\t{}\n", body.len(), hex));
    }
    print!("{out}");
}
