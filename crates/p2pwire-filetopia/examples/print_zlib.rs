//! Print zlib streams this crate produced, for the client to decompress.
use p2pwire_filetopia::zlib::deflate;

fn main() {
    let mut out = String::new();
    for (name, payload) in [
        ("ramp64", (0u8..64).map(|i| i.wrapping_mul(7).wrapping_add(3)).collect::<Vec<u8>>()),
        ("ramp256", (0u8..=255u8).map(|i| i.wrapping_mul(7).wrapping_add(3)).collect::<Vec<u8>>()),
        ("a1000", vec![b'a'; 1000]),
        ("empty", Vec::new()),
    ] {
        let z = deflate(&payload).expect("deflate");
        let hex: String = z.iter().map(|b| format!("{b:02x}")).collect();
        out.push_str(&format!("{name}\t{}\t{hex}\n", payload.len()));
    }
    print!("{out}");
}
