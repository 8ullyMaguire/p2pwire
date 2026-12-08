//! `ed2k://` links.
//!
//! ```text
//! ed2k://|file|<name>|<size>|<hash>|/                          plain
//! ed2k://|file|<name>|<size>|<hash>|<part-hash-set>|/         multi-part
//! ed2k://|file|<name>|<size>|<hash>|h=<A32>|<AICH hash>|/     with AICH
//! ed2k://|server|<ip>|<port>|/                                a server
//! ed2k://|serverlist|<url>|/                                  a server list
//! ```
//!
//! The **name** is percent-encoded; `|` inside a name is written `|` only in
//! links produced by some clients, so a parser accepts a name containing `|` and
//! splits on the *last* fields rather than the first. Size and hash are always
//! the two fields after the name.

use crate::hash::FileHash;

/// A parsed `ed2k://` link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ed2kLink {
    /// `ed2k://|file|name|size|hash|…|/`
    File {
        name: String,
        size: u64,
        hash: FileHash,
        /// The AICH root hash, when the link carries `h=<hex>`.
        aich: Option<FileHash>,
    },
    /// `ed2k://|server|ip|port|/`
    Server { host: String, port: u16 },
    /// `ed2k://|serverlist|<url>|/`
    ServerList { url: String },
}

impl Ed2kLink {
    /// Build a file link. The name is percent-encoded for `|`, `/` and `%`.
    pub fn file(name: &str, size: u64, hash: FileHash) -> Ed2kLink {
        Ed2kLink::File { name: name.to_string(), size, hash, aich: None }
    }

    /// Render the link in the form clients paste around.
    pub fn render(&self) -> String {
        match self {
            Ed2kLink::File { name, size, hash, aich } => {
                let n = encode_name(name);
                match aich {
                    None => format!("ed2k://|file|{}|{}|{}|/", n, size, hash.to_hex()),
                    Some(a) => format!(
                        "ed2k://|file|{}|{}|{}|h={}|/",
                        n,
                        size,
                        hash.to_hex(),
                        a.to_hex()
                    ),
                }
            }
            Ed2kLink::Server { host, port } => format!("ed2k://|server|{}|{}|/", host, port),
            Ed2kLink::ServerList { url } => format!("ed2k://|serverlist|{}|/", url),
        }
    }
}

/// Percent-encode the characters that would break a link's field structure.
///
/// `|` is the field separator, `%` starts an escape, and `/` would end the link.
fn encode_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for b in name.bytes() {
        match b {
            b'%' => out.push_str("%25"),
            b'|' => out.push_str("%7C"),
            b'/' => out.push_str("%2F"),
            0x5c => out.push_str("%5C"), // backslash
            _ => out.push(b as char),
        }
    }
    out
}

fn decode_name(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hexs = std::str::from_utf8(&b[i + 1..i + 3]).ok();
            if let Some(v) = hexs.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    // eD2K links are historically not UTF-8; fall back to a lossy read rather
    // than refusing a link over its file name.
    String::from_utf8_lossy(&out).into_owned()
}

/// Parse an `ed2k://` link. Returns `None` for anything malformed.
pub fn parse(link: &str) -> Option<Ed2kLink> {
    let rest = link.strip_prefix("ed2k://|")?;
    let body = rest.strip_suffix("|/").unwrap_or_else(|| rest.strip_suffix('|').unwrap_or(rest));
    let fields: Vec<&str> = body.split('|').collect();
    let kind = *fields.first()?;

    match kind {
        "file" => {
            // The name may itself contain '|' in links produced without
            // encoding, so take the name as everything between "file" and the
            // first field that parses as a size followed by a hash.
            let tail = &fields[1..];
            // Find the boundary: the last three-or-more fields are
            // size, hash, and then optional aich, with the link ending '/'.
            // Walk from the right: aich (h=...), hash (32 hex), size (digits).
            let n = tail.len();
            if n < 3 {
                return None;
            }
            // Identify the size and hash by position from the right, skipping an
            // optional h= field.
            let (size_idx, hash_idx, aich_idx) = if tail[n - 1].starts_with("h=") {
                (n - 3, n - 2, Some(n - 1))
            } else {
                (n - 2, n - 1, None)
            };
            let size: u64 = tail[size_idx].parse().ok()?;
            let hash = FileHash::from_hex(tail[hash_idx])?;
            let aich = match aich_idx {
                Some(i) => {
                    let v = tail[i].strip_prefix("h=")?;
                    Some(FileHash::from_hex(v)?)
                }
                None => None,
            };
            let name = decode_name(&tail[..size_idx].join("|"));
            Some(Ed2kLink::File { name, size, hash, aich })
        }
        "server" => {
            // "ed2k://|server|1.2.3.4|4661|/" strips to "server|1.2.3.4|4661": 3 fields.
            if fields.len() < 3 {
                return None;
            }
            let host = fields[1].to_string();
            let port: u16 = fields[2].parse().ok()?;
            Some(Ed2kLink::Server { host, port })
        }
        "serverlist" => {
            let url = fields.get(1)?.to_string();
            Some(Ed2kLink::ServerList { url })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash() -> FileHash {
        FileHash::from_hex("31d6cfe0d16ae931b73c59d7e0c089c0").unwrap()
    }

    #[test]
    fn a_plain_file_link_round_trips() {
        let l = Ed2kLink::file("some.mkv", 1234, hash());
        let s = l.render();
        assert_eq!(s, "ed2k://|file|some.mkv|1234|31d6cfe0d16ae931b73c59d7e0c089c0|/");
        assert_eq!(parse(&s), Some(l));
    }

    #[test]
    fn a_pipe_in_the_name_does_not_break_the_parse() {
        // Some clients do not encode the separator, so a parsed name may hold '|'.
        let l = Ed2kLink::file("a|b.mkv", 7, hash());
        let s = l.render();
        assert!(s.contains("%7C"));
        assert_eq!(parse(&s), Some(l));

        // and the unencoded form must still parse
        let raw = "ed2k://|file|a|b.mkv|7|31d6cfe0d16ae931b73c59d7e0c089c0|/";
        match parse(raw) {
            Some(Ed2kLink::File { name, size, .. }) => {
                assert_eq!(name, "a|b.mkv");
                assert_eq!(size, 7);
            }
            other => panic!("unencoded pipe name did not parse: {other:?}"),
        }
    }

    #[test]
    fn an_aich_field_is_parsed_and_kept() {
        let a = FileHash::from_hex("0123456789abcdef0123456789abcdef").unwrap();
        let s = format!("ed2k://|file|x|9|{}|h={}|/", hash().to_hex(), a.to_hex());
        match parse(&s) {
            Some(Ed2kLink::File { aich, size, .. }) => {
                assert_eq!(aich, Some(a));
                assert_eq!(size, 9);
            }
            other => panic!("aich link did not parse: {other:?}"),
        }
        let l = Ed2kLink::File { name: "x".into(), size: 9, hash: hash(), aich: Some(a) };
        assert_eq!(parse(&l.render()), Some(l));
    }

    #[test]
    fn server_and_serverlist_links_parse() {
        assert_eq!(
            parse("ed2k://|server|1.2.3.4|4661|/"),
            Some(Ed2kLink::Server { host: "1.2.3.4".into(), port: 4661 })
        );
        assert_eq!(
            parse("ed2k://|serverlist|http://example.org/list.met|/"),
            Some(Ed2kLink::ServerList { url: "http://example.org/list.met".into() })
        );
    }

    #[test]
    fn malformed_links_are_refused() {
        for bad in [
            "",
            "http://example.org",
            "ed2k://|file|short|",
            "ed2k://|file|x|notanumber|31d6cfe0d16ae931b73c59d7e0c089c0|/",
            "ed2k://|file|x|1|notahash|/",
            "ed2k://|server|1.2.3.4|/",
            "ed2k://|weird|a|b|/",
        ] {
            assert_eq!(parse(bad), None, "must refuse {bad:?}");
        }
    }

    #[test]
    fn a_name_with_a_percent_is_not_double_decoded() {
        let l = Ed2kLink::file("100%.mkv", 3, hash());
        let s = l.render();
        assert!(s.contains("100%25.mkv"));
        assert_eq!(parse(&s), Some(l));
    }
}
