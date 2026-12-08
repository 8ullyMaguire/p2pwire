
use p2pwire_gnutella::{Handshake, Parsed, Start};
fn main() {
    let path = std::env::args().nth(1).expect("corpus path");
    let data = std::fs::read(path).unwrap();
    for block in data.split(|&b| b == 0) {
        match Handshake::parse(block) {
            Ok(Parsed::Complete(h, _)) => {
                let head = match &h.start {
                    Start::Connect { major, minor } => format!("connect {major}.{minor}"),
                    Start::Response { code, reason, .. } => format!("resp {code} {reason}"),
                };
                let mut out = head;
                for (n, v) in h.headers.iter() { out.push_str(&format!(";{n}={v}")); }
                println!("{out}");
            }
            _ => println!("REFUSED"),
        }
    }
}
