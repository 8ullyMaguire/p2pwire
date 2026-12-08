//! Hex helpers with one deliberate restriction: nothing here turns a byte
//! buffer into a *fixture* without going through [`is_private`], because a
//! capture of someone else's protocol contains other people's addresses and
//! file names.

/// Lowercase hex, no separators.
pub fn encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Spaced uppercase hex, the shape used in `xxd`-style documentation.
pub fn dump(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 3);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        use std::fmt::Write;
        let _ = write!(s, "{b:02X}");
    }
    s
}

/// Decode hex, tolerating spaces and any case. `None` on odd length or a
/// non-hex character.
pub fn decode(s: &str) -> Option<Vec<u8>> {
    let cleaned: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if cleaned.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    let val = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    for pair in cleaned.chunks(2) {
        out.push((val(pair[0])? << 4) | val(pair[1])?);
    }
    Some(out)
}

/// True for an IPv4 address a fixture must not contain: anything that is not a
/// documentation range. 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24 are
/// reserved for documentation by RFC 5737 (plus loopback and private ranges,
/// which are already safe).
pub fn is_private(ip: [u8; 4]) -> bool {
    let [a, b, c, _] = ip;
    let private = a == 10
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 127)
        || (a == 169 && b == 254);
    let documentation = (a == 192 && b == 0 && c == 2)
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113);
    private || documentation
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let b = [0x00, 0x18, 0x52, 0x8f, 0x85, 0x1b, 0xff];
        let e = encode(&b);
        assert_eq!(e, "0018528f851bff");
        assert_eq!(decode(&e).unwrap(), b);
    }

    #[test]
    fn decode_tolerates_the_shape_docs_use() {
        assert_eq!(decode("00 18 52 8F 85 1B").unwrap(), vec![0x00, 0x18, 0x52, 0x8f, 0x85, 0x1b]);
    }

    #[test]
    fn decode_rejects_garbage() {
        assert!(decode("0").is_none(), "odd length");
        assert!(decode("zz").is_none(), "non-hex");
    }

    #[test]
    fn dump_is_spaced_uppercase() {
        assert_eq!(dump(&[0xde, 0xad]), "DE AD");
    }

    #[test]
    fn a_real_peer_address_is_not_private() {
        // 91.219.237.221 is a live bootstrap address observed in a capture.
        assert!(!is_private([91, 219, 237, 221]));
        assert!(!is_private([8, 8, 8, 8]));
    }

    #[test]
    fn documentation_and_private_ranges_are_safe() {
        for ip in [[192, 0, 2, 1], [198, 51, 100, 7], [203, 0, 113, 9], [10, 201, 0, 2],
                   [192, 168, 1, 1], [127, 0, 0, 1], [169, 254, 3, 4]] {
            assert!(is_private(ip), "{ip:?} should be safe to publish");
        }
    }
}
