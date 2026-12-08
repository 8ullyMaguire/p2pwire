
use std::env;
fn main() {
    for arg in env::args().skip(1) {
        let with_checksum = arg.starts_with('+');
        let name = if with_checksum { &arg[1..] } else { &arg[..] };
        let field = p2pwire_winny::filename::encode(name.as_bytes(), with_checksum);
        let hex: String = field.iter().map(|b| format!("{b:02x}")).collect();
        println!("{hex}");
    }
}
