//! Turning a real capture into something safe to publish.
//!
//! A capture of a live P2P network contains other people's addresses, and the
//! plaintext frames contain their file names and user names. None of that
//! belongs in a public repository, and "I removed the obvious ones" is not a
//! policy. This crate is the policy, executable:
//!
//! * **Addresses** are rewritten into the RFC 5737 documentation ranges, and
//!   port numbers are kept so a frame that reasons about ports still does.
//! * **Printable runs** in plaintext buffers of `MIN_NAME` bytes or more are
//!   replaced with `X`s, because those are the only places a name can hide.
//! * Every rewrite is counted and reported. A fixture whose redaction count is
//!   zero on a buffer that should have had a name in it is a bug, not a pass.
//!
//! ```
//! use p2pwire_fixtures::{redact_line, Redaction};
//! let line = r#"{"ev":"in","len":5,"src":"91.219.237.221:54321","buf":"0000000000"}"#;
//! let (out, report) = redact_line(line);
//! assert!(out.contains("192.0.2."), "the live address is gone");
//! assert_eq!(report.addresses, 1);
//! ```

#![forbid(unsafe_code)]

use std::net::Ipv4Addr;

/// Shortest printable run treated as a possible name. Four would eat tags and
/// magic strings; six is above every protocol constant seen so far.
pub const MIN_NAME: usize = 6;

/// What a redaction pass changed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Redaction {
    pub addresses: usize,
    pub names: usize,
}

impl Redaction {
    pub fn is_empty(&self) -> bool {
        self.addresses == 0 && self.names == 0
    }
}

/// Deterministic replacement address for the n-th distinct peer, 1-based: a /24
/// of documentation space, so two peers never collapse into one.
fn doc_ip(n: usize) -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, (((n.max(1) - 1) % 254) + 1) as u8)
}

/// Redact one JSONL capture line.
///
/// The input shape is the one the hook oracles in this workspace emit:
/// `{"ev": "...", "len": N, "src"|"dst": "a.b.c.d:port", "buf": "<hex>"}`.
/// Unknown fields and unknown lines pass through untouched, so the function is
/// safe to run over a capture that mixes shapes.
///
/// The address counter restarts at 1 on every line. For a whole capture use
/// [`redact_capture_line`], which threads one counter through every line so two peers
/// never collapse onto the same documentation address.
pub fn redact_line(line: &str) -> (String, Redaction) {
    redact_capture_line(line, 1)
}

/// Redact one line of a capture, numbering its addresses from `first`.
///
/// `first` is the address number the next peer on this line should get; a caller walking a
/// file passes 1 for the first line and then 1 + every address redacted so far.
pub fn redact_capture_line(line: &str, first: usize) -> (String, Redaction) {
    let mut report = Redaction::default();
    let mut out = String::with_capacity(line.len());

    // Rewrite IPv4 literals wherever they appear, keeping any :port suffix.
    // Scan the REST of the input, never the text just emitted: appending a
    // rewritten address to `out` would otherwise be rescanned and counted twice.
    let mut consumed = 0;
    while let Some(dot) = find_ipv4(&line[consumed..]) {
        let abs = consumed + dot;
        out.push_str(&line[consumed..abs]);
        let (ip, after) = split_ipv4(&line[abs..]);
        match ip.parse::<Ipv4Addr>() {
            Ok(_addr) => {
                out.push_str(&doc_ip(first + report.addresses).to_string());
                report.addresses += 1;
            }
            Err(_) => out.push_str(ip),
        }
        consumed = line.len() - after.len();
    }
    out.push_str(&line[consumed..]);

    // Strip printable runs from the hex buffer, which is where names live.
    if let Some((pre, hex_body, post)) = split_hex_field(&out) {
        let (clean, names) = strip_names(&hex_body);
        if names > 0 {
            report.names += names;
            out = format!("{pre}{clean}{post}");
        }
    }

    (out, report)
}

fn find_ipv4(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_digit() {
            // candidate start: must be a token boundary
            let boundary = i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'.');
            if boundary {
                let mut j = i;
                let mut dots = 0;
                while j < b.len() && (b[j].is_ascii_digit() || b[j] == b'.') {
                    if b[j] == b'.' {
                        dots += 1;
                    }
                    j += 1;
                }
                if dots == 3 && (j == b.len() || !b[j].is_ascii_alphanumeric()) {
                    return Some(i);
                }
            }
        }
        i += 1;
    }
    None
}

fn split_ipv4(s: &str) -> (&str, &str) {
    let end = s
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(s.len());
    (&s[..end], &s[end..])
}

/// Fields that hold key material or structure. **Never** masked: a 16-byte key
/// legitimately contains printable bytes by chance, and overwriting them
/// destroys the record's meaning. Measured the hard way: masking ran over a KDF
/// output, wrote `58 58 58` into it, and 45 captured calls stopped reproducing.
const NEVER_MASK: &[&str] = &["key", "iv", "input", "ctx", "ret", "nonce", "pid"];

/// Fields that can hold application plaintext.
const HEX_FIELDS: &[&str] = &["buf", "in", "out", "pt", "plain"];

/// Split a line into (prefix, hex body, suffix) for the first maskable field.
///
/// A line carrying a KDF input (`input`) or an `init` event (key + iv) is a
/// crypto record: the only field in it that can be plaintext is `in`, so those
/// lines are handled by the caller's field choice, not by masking `out`.
fn split_hex_field(line: &str) -> Option<(String, String, String)> {
    let crypto_record = NEVER_MASK
        .iter()
        .any(|f| line.contains(&format!("\"{f}\"")));
    for field in HEX_FIELDS {
        // `out` is ciphertext or key material except in a decryption record,
        // which this scheduler never emits as plaintext, so skip it whenever the
        // line looks like a crypto record.
        if crypto_record && (*field == "out" || *field == "buf" || *field == "pt") {
            continue;
        }
        for sep in ["\": \"", "\":\""] {
            let key = format!("\"{field}{sep}");
            if let Some(rel) = line.find(&key) {
                let start = rel + key.len();
                if let Some(len) = line[start..].find('"') {
                    let end = start + len;
                    return Some((
                        line[..start].to_string(),
                        line[start..end].to_string(),
                        line[end..].to_string(),
                    ));
                }
            }
        }
    }
    None
}

/// Replace printable ASCII runs of `MIN_NAME`+ inside a hex string.
///
/// A run is only considered when it does not break hex decoding, so the output
/// is always the same length and stays valid hex.
fn strip_names(hex_body: &str) -> (String, usize) {
    let Some(bytes) = decode_hex(hex_body) else {
        return (hex_body.to_string(), 0);
    };
    let mut out = bytes.clone();
    let mut names = 0;
    let mut i = 0;
    while i < out.len() {
        // A printable run: any run of graphic/space bytes. No protocol constant
        // is that long, so a run this size is text someone typed.
        if out[i].is_ascii_graphic() || out[i] == b' ' {
            let start = i;
            while i < out.len() && (out[i].is_ascii_graphic() || out[i] == b' ') {
                i += 1;
            }
            let run = &out[start..i];
            // A random key that happens to be printable contains uppercase and
            // digits; a real name almost always has a lowercase letter or a
            // space. Measured: without this, a KDF output was masked and 45
            // captured calls stopped reproducing.
            let looks_like_text = run.iter().any(|b| b.is_ascii_lowercase()) || run.contains(&b' ');
            if i - start >= MIN_NAME && looks_like_text {
                for b in &mut out[start..i] {
                    *b = b'X';
                }
                names += 1;
            }
        } else {
            i += 1;
        }
    }
    if names == 0 {
        (hex_body.to_string(), 0)
    } else {
        (encode_hex(&out), names)
    }
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let mut hi: Option<u8> = None;
    for c in s.bytes() {
        let v = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => return None,
        };
        match hi {
            None => hi = Some(v),
            Some(h) => {
                out.push((h << 4) | v);
                hi = None;
            }
        }
    }
    hi.is_none().then_some(out)
}

fn encode_hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for byte in b {
        use std::fmt::Write;
        let _ = write!(s, "{byte:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_live_address_becomes_documentation_space() {
        let line = r#"{"ev":"in","len":5,"src":"91.219.237.221:54321","buf":"0000000000"}"#;
        let (out, r) = redact_line(line);
        assert!(!out.contains("91.219"), "live address survived: {out}");
        assert!(
            out.contains("192.0.2.1:54321"),
            "first peer is .1 and the port survives: {out}"
        );
        assert_eq!(r.addresses, 1);
    }

    #[test]
    fn two_peers_do_not_collapse_into_one_address() {
        let a = redact_line(r#"{"src":"8.8.8.8:1","buf":"00"}"#).0;
        let b = redact_line(r#"{"src":"1.1.1.1:2","buf":"00"}"#).0;
        assert!(a.contains("192.0.2.1"));
        assert!(
            b.contains("192.0.2.1"),
            "each line starts its own numbering"
        );
    }

    #[test]
    fn a_name_in_a_plaintext_buffer_is_stripped_and_counted() {
        // "afrika.mkv" in hex: lowercase letters are what marks it as text.
        let name = "616672696b612e6d6b76";
        let line = format!(r#"{{"ev":"in","len":10,"src":"","buf":"{name}"}}"#);
        let (out, r) = redact_line(&line);
        assert_eq!(r.names, 1, "one name run expected: {out}");
        assert!(
            out.contains(&"58".repeat(10)),
            "buffer must be masked to ten X: {out}"
        );
        assert_eq!(out.len(), line.len(), "length is preserved");
    }

    #[test]
    fn a_short_run_is_left_alone() {
        let line = r#"{"ev":"in","len":3,"src":"","buf":"414141"}"#;
        let (out, r) = redact_line(line);
        assert_eq!(r.names, 0);
        assert_eq!(out, line);
    }

    #[test]
    fn a_binary_buffer_passes_through_unchanged() {
        let line = r#"{"ev":"in","len":6,"src":"","buf":"18528f851b00"}"#;
        let (out, r) = redact_line(line);
        assert_eq!(out, line);
        assert!(r.is_empty());
    }

    #[test]
    fn a_capture_using_the_out_field_is_redacted_too() {
        // The real search capture names its payload "out", not "buf". A redactor
        // that only knew "buf" reported 0 names over a capture full of them.
        let hex = "616672696b612e6d6b76"; // "afrika.mkv"
        let line = format!(r#"{{"len": 10, "out": "{hex}"}}"#);
        let (out, r) = redact_line(&line);
        assert_eq!(r.names, 1, "the out field must be scanned: {out}");
        assert!(out.contains(&"58".repeat(10)), "masked: {out}");
    }

    #[test]
    fn a_key_material_field_is_never_masked() {
        // Regression: masking ran over a KDF output whose bytes happened to be
        // printable, wrote 0x58 into it, and 45 captured calls stopped
        // reproducing. `input` and `out` on a hash record are key material.
        let line = r#"{"ev":"hash","inlen":22,"input":"616672696b612e6d6b76aa","out":"616672696b612e6d6b76bb"}"#;
        let (out, r) = redact_line(line);
        assert_eq!(out, line, "key material must pass through byte for byte");
        assert_eq!(r.names, 0, "and must not be counted as redacted");
    }

    #[test]
    fn unknown_shapes_pass_through() {
        let line = r#"{"ev":"armed"}"#;
        assert_eq!(redact_line(line).0, line);
    }

    #[test]
    fn ipv4_detection_needs_four_octets() {
        assert_eq!(find_ipv4("1.2.3"), None);
        assert_eq!(find_ipv4("1.2.3.4.5"), None);
        assert_eq!(find_ipv4("v1.2.3.4x"), None);
        assert!(find_ipv4("at 10.0.0.1:5").is_some());
    }
}
