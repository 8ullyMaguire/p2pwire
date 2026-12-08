//! Generate publishable fixtures from a capture, then report what was hidden.
//!
//! Usage:
//!   cargo run --release -p p2pwire-fixtures --bin redact -- <in.jsonl> <out.jsonl>
//!
//! Prints one line per capture: how many addresses and name runs were redacted.
//! A zero on a capture that should contain names is a reason to look, not a pass.

use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 2 {
        eprintln!("usage: redact <in.jsonl> <out.jsonl>");
        return ExitCode::from(2);
    }
    let (src, dst) = (&args[0], &args[1]);

    let input = match File::open(src) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("open {src}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let output = match File::create(dst) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("create {dst}: {e}");
            return ExitCode::FAILURE;
        }
    };

    let mut reader = BufReader::new(input);
    let mut writer = BufWriter::new(output);
    let mut lines = 0usize;
    let mut addresses = 0usize;
    let mut names = 0usize;
    let mut buf = String::new();

    loop {
        buf.clear();
        match reader.read_line(&mut buf) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) => {
                eprintln!("read {src}: {e}");
                return ExitCode::FAILURE;
            }
        }
        let (redacted, report) = p2pwire_fixtures::redact_line(buf.trim_end_matches('\n'));
        addresses += report.addresses;
        names += report.names;
        lines += 1;
        if writeln!(writer, "{redacted}").is_err() {
            eprintln!("write {dst}");
            return ExitCode::FAILURE;
        }
    }

    if writer.flush().is_err() {
        eprintln!("flush {dst}");
        return ExitCode::FAILURE;
    }
    println!("{dst}: {lines} lines, {addresses} addresses, {names} name runs redacted");
    ExitCode::SUCCESS
}
