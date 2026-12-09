//! Print frames this crate produces, for the client's own reader to consume.
use p2pwire_filetopia::frame::frame;
use p2pwire_filetopia::header::HeaderType;
use p2pwire_filetopia::zlib::deflate;

fn main() {
    let text = b"hello from the crate";
    let mut out = String::new();
    // ReqSmall: raw body, never inflated by the reader.
    let raw = frame(HeaderType::ReqSmall, text, b"freqhead").expect("frame");
    out.push_str(&format!("reqsmall\t{}\t{}\n", text.len(), hex(&raw)));
    // Group: deflated, so the client must decrypt then inflate.
    let comp = deflate(text).expect("deflate");
    let z = frame(HeaderType::Group, &comp, b"freqhead").expect("frame");
    out.push_str(&format!("group\t{}\t{}\n", text.len(), hex(&z)));
    print!("{out}");
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
