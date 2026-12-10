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

/// What the run hid, summed over every line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Summary {
    pub lines: usize,
    pub addresses: usize,
    pub names: usize,
}

/// Redact `src` into `dst`, line by line.
///
/// This is the only path by which a capture becomes public, so it is a function rather than
/// the body of `main`: a test can then feed it a capture and read the file it wrote.
pub fn run(src: &str, dst: &str) -> Result<Summary, String> {
    let input = File::open(src).map_err(|e| format!("open {src}: {e}"))?;
    let output = File::create(dst).map_err(|e| format!("create {dst}: {e}"))?;

    let mut reader = BufReader::new(input);
    let mut writer = BufWriter::new(output);
    let mut summary = Summary::default();
    let mut buf = String::new();

    loop {
        buf.clear();
        match reader.read_line(&mut buf) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) => return Err(format!("read {src}: {e}")),
        }
        let (redacted, report) = p2pwire_fixtures::redact_capture_line(
            buf.trim_end_matches('\n'),
            1 + summary.addresses,
        );
        summary.addresses += report.addresses;
        summary.names += report.names;
        summary.lines += 1;
        writeln!(writer, "{redacted}").map_err(|_| format!("write {dst}"))?;
    }

    writer.flush().map_err(|_| format!("flush {dst}"))?;
    Ok(summary)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 2 {
        eprintln!("usage: redact <in.jsonl> <out.jsonl>");
        return ExitCode::from(2);
    }
    match run(&args[0], &args[1]) {
        Ok(s) => {
            println!(
                "{}: {} lines, {} addresses, {} name runs redacted",
                args[1], s.lines, s.addresses, s.names
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("p2pwire-redact-{}-{name}", std::process::id()));
        p
    }

    fn write_capture(lines: &[&str]) -> std::path::PathBuf {
        let p = scratch("in.jsonl");
        let mut s = String::new();
        for l in lines {
            s.push_str(l);
            s.push('\n');
        }
        std::fs::write(&p, s).expect("capture written");
        p
    }

    #[test]
    fn every_line_is_rewritten_and_the_totals_are_sums() {
        let src = write_capture(&[
            r#"{"ev":"in","src":"91.219.237.221:1","buf":"616263646566"}"#,
            r#"{"ev":"in","src":"10.1.2.3:2"}"#,
            r#"{"ev":"close"}"#,
        ]);
        let dst = scratch("out.jsonl");
        let s = run(src.to_str().unwrap(), dst.to_str().unwrap()).expect("runs");

        // Two lines carry an address, so the total is a sum: a last-line-wins bug shows as 1.
        assert_eq!(s.addresses, 2, "addresses are accumulated across lines");
        assert_eq!(s.names, 1, "one name run, on the first line");
        assert_eq!(s.lines, 3);

        let out = std::fs::read_to_string(&dst).expect("output read");
        let want = concat!(
            "{\"ev\":\"in\",\"src\":\"192.0.2.1:1\",\"buf\":\"585858585858\"}\n",
            "{\"ev\":\"in\",\"src\":\"192.0.2.2:2\"}\n",
            "{\"ev\":\"close\"}\n"
        );
        assert_eq!(out, want, "the file on disk is what the summary describes");
    }

    #[test]
    fn a_line_without_a_trailing_newline_is_still_a_line() {
        let src = scratch("in-noeol.jsonl");
        std::fs::write(&src, r#"{"ev":"in","src":"10.0.0.9"}"#).expect("written");
        let dst = scratch("out-noeol.jsonl");
        let s = run(src.to_str().unwrap(), dst.to_str().unwrap()).expect("runs");
        assert_eq!(s.lines, 1);
        assert_eq!(s.addresses, 1);
        assert_eq!(
            std::fs::read_to_string(&dst).unwrap(),
            "{\"ev\":\"in\",\"src\":\"192.0.2.1\"}\n",
            "one line in, one terminated line out"
        );
    }

    #[test]
    fn a_capture_that_cannot_be_written_says_which_operation_failed() {
        // Both errors mention the path; only the operation word tells an operator which of
        // the two arguments to look at.
        let src = write_capture(&[r#"{"ev":"close"}"#]);
        let dst = scratch("missing-dir/out.jsonl");
        let err = run(src.to_str().unwrap(), dst.to_str().unwrap()).expect_err("must refuse");
        assert!(err.starts_with("create "), "got {err}");
    }

    #[test]
    fn a_missing_capture_is_an_error_not_a_silent_empty_file() {
        let dst = scratch("never.jsonl");
        let err = run("/nonexistent/p2pwire/capture.jsonl", dst.to_str().unwrap())
            .expect_err("must refuse");
        assert!(err.starts_with("open "), "got {err}");
    }
}
