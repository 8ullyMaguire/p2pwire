
use p2pwire_winny::uploadblock::UploadBlock;
fn main() {
    let b = UploadBlock { work: 0x1122_3344, block: 7, digest: [0xAB; 16], payload: (0u8..40).collect() };
    let w = b.encode().unwrap();
    let h: String = w.iter().map(|x| format!("{x:02x}")).collect();
    println!("wire={} body={}", w.len(), w.len() - 1);
    println!("hex={h}");
    println!("byte_at_24={:02x} byte_at_23={:02x}", w[25], w[24]);
}
