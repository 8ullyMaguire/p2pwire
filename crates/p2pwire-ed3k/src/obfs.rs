//! Datagram obfuscation (§4.3).
//!
//! ```text
//! salt(8) ‖ mask( magic(4) ‖ kp(1) ‖ pad(pad_len) ‖ body )
//! key    = H("ed3k v1 obfs", net_id ‖ obf_id ‖ dir ‖ salt)
//! stream = BLAKE3 keyed XOF (key, empty message)
//! ```
//!
//! The mask is not encryption: it removes fixed bytes from the wire so a passive
//! observer cannot classify traffic by a magic number. QUIC above it is what
//! provides confidentiality.

use crate::hash::h;
use crate::identity::NodeId;

/// `"e3k"`, version 1 — checked after unmasking.
pub const MAGIC: [u8; 4] = [0x65, 0x33, 0x6b, 0x01];

/// Salt values that MUST NOT start a datagram: they are eD2K/eMule UDP plaintext
/// headers, and a legacy node at a stale address must not parse an ed3k datagram
/// as one. A sender re-rolls; a receiver does not check.
pub const FORBIDDEN_SALT0: [u8; 7] = [0xe3, 0xe4, 0xe5, 0xc5, 0xd4, 0xa3, 0xb2];

/// Datagram kind: bits 7-6 of `kp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Data = 0,
    Handshake = 1,
    Fragment = 2,
    Probe = 3,
}

impl Kind {
    pub fn from_u8(v: u8) -> Option<Kind> {
        Some(match v {
            0 => Kind::Data,
            1 => Kind::Handshake,
            2 => Kind::Fragment,
            3 => Kind::Probe,
            _ => return None,
        })
    }

    /// How many bytes of the datagram after the salt are masked.
    ///
    /// `DATA` masks only header, padding and the first 64 bytes of the QUIC
    /// packet — the rest is AEAD ciphertext and masking it would buy nothing.
    /// Everything else is masked whole.
    fn masked_len(self, total_after_salt: usize, header_and_pad: usize) -> usize {
        match self {
            Kind::Data => (header_and_pad + 64).min(total_after_salt),
            _ => total_after_salt,
        }
    }
}

/// Which direction a datagram travels, from the point of view of the node that
/// accepted the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    /// To the accepting node.
    To = 0x00,
    /// From the accepting node.
    From = 0x01,
}

/// `net_id = H("ed3k v1 net", name)[0..16)`; empty in the public network.
pub fn net_id(name: Option<&[u8]>) -> Vec<u8> {
    match name {
        None => Vec::new(),
        Some(n) => crate::hash::h128("ed3k v1 net", n).to_vec(),
    }
}

/// The per-datagram mask key.
pub fn mask_key(net_id: &[u8], obf_id: &[u8; 12], dir: Dir, salt: &[u8; 8]) -> [u8; 32] {
    let mut pre = Vec::with_capacity(net_id.len() + 12 + 1 + 8);
    pre.extend_from_slice(net_id);
    pre.extend_from_slice(obf_id);
    pre.push(dir as u8);
    pre.extend_from_slice(salt);
    h("ed3k v1 obfs", &pre)
}

/// The keystream: BLAKE3 keyed mode, `key` as the key, empty message.
pub fn keystream(key: &[u8; 32], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let hasher = blake3::Hasher::new_keyed(key);
    hasher.finalize_xof().fill(&mut out);
    out
}

fn xor_in_place(buf: &mut [u8], stream: &[u8]) {
    for (b, s) in buf.iter_mut().zip(stream.iter()) {
        *b ^= *s;
    }
}

/// A datagram split into its parts, after unmasking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram {
    pub kind: Kind,
    pub pad_len: u8,
    pub pad: Vec<u8>,
    pub body: Vec<u8>,
}

/// Build a datagram. `body` is the `kind`-specific payload; `pad_len` must be
/// 0..=63 and `pad` must be exactly that long.
pub fn seal(
    net_id: &[u8],
    obf_id: &[u8; 12],
    dir: Dir,
    salt: &[u8; 8],
    kind: Kind,
    pad: &[u8],
    body: &[u8],
) -> Vec<u8> {
    assert!(pad.len() <= 63, "pad_len must fit in 6 bits");
    let kp = ((kind as u8) << 6) | pad.len() as u8;

    let mut plain = Vec::with_capacity(5 + pad.len() + body.len());
    plain.extend_from_slice(&MAGIC);
    plain.push(kp);
    plain.extend_from_slice(pad);
    plain.extend_from_slice(body);

    let total_after_salt = plain.len();
    let header_and_pad = 5 + pad.len();
    let n = kind.masked_len(total_after_salt, header_and_pad);

    let key = mask_key(net_id, obf_id, dir, salt);
    let stream = keystream(&key, n);
    xor_in_place(&mut plain[..n], &stream);

    let mut out = Vec::with_capacity(8 + plain.len());
    out.extend_from_slice(salt);
    out.extend_from_slice(&plain);
    out
}

/// Parse and unmask a datagram. Returns `None` for anything that does not belong
/// to this network, node or direction — a stray datagram is dropped, never
/// answered (§4.5).
pub fn parse(net_id: &[u8], obf_id: &[u8; 12], dir: Dir, datagram: &[u8]) -> Option<Datagram> {
    if datagram.len() < 8 + 5 {
        return None;
    }
    let mut salt = [0u8; 8];
    salt.copy_from_slice(&datagram[..8]);

    let mut buf = datagram[8..].to_vec();

    // The kind is inside the masked part, so the keystream length depends on it:
    // unmask the header first (always fully masked), read kp, then unmask the
    // rest to the depth that kind allows.
    let key = mask_key(net_id, obf_id, dir, &salt);
    let head_stream = keystream(&key, 5);
    xor_in_place(&mut buf[..5], &head_stream);

    if buf[..4] != MAGIC {
        return None;
    }
    let kp = buf[4];
    let kind = Kind::from_u8(kp >> 6)?;
    let pad_len = kp & 0x3f;

    if buf.len() < 5 + pad_len as usize {
        return None;
    }
    let n = kind.masked_len(buf.len(), 5 + pad_len as usize);
    let stream = keystream(&key, n);
    xor_in_place(&mut buf[..n], &stream);

    let pad = buf[5..5 + pad_len as usize].to_vec();
    let body = buf[5 + pad_len as usize..].to_vec();

    Some(Datagram { kind, pad_len, pad, body })
}

/// Render a datagram for a hexdump, with the salt in the clear.
pub fn describe(d: &Datagram) -> String {
    format!(
        "kind={:?} pad_len={} body={} B",
        d.kind,
        d.pad_len,
        d.body.len()
    )
}

/// The `obf_id` of the node that accepted the connection, from its node ID.
pub fn obf_id_of(id: &NodeId) -> [u8; 12] {
    crate::identity::obf_id(id)
}

/// Whether a candidate salt must be re-rolled (§4.3). Exported so a sender has
/// one place to ask.
pub fn is_forbidden_salt(salt: &[u8; 8]) -> bool {
    FORBIDDEN_SALT0.contains(&salt[0])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    fn obf() -> [u8; 12] {
        let v = hex("cf617f4479e97358c9d31741");
        let mut a = [0u8; 12];
        a.copy_from_slice(&v);
        a
    }

    #[test]
    fn the_obfuscation_vectors_of_the_spec_hold() {
        // vectors-v1.md § Obfuscation.
        let salt = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let k = mask_key(&[], &obf(), Dir::To, &salt);
        assert_eq!(hex::encode(k), "015bc0e543423a9ede489325944e161ff19848369026217d2944ecd547e08588");
        assert_eq!(hex::encode(&keystream(&k, 16)), "a2fc1a781aeacf37ad1b0d2e1112db08");

        let k = mask_key(&[], &obf(), Dir::From, &salt);
        assert_eq!(hex::encode(k), "044d7656afac36bcaf6015a915045f7c3ce8f1da93d2cde4edfcde8285b62fe2");
        assert_eq!(hex::encode(&keystream(&k, 16)), "483efeb0ed02110f46e2e17ffb58c1ee");

        let net = net_id(Some(b"ed3k test"));
        assert_eq!(hex::encode(&net), "19f07e3be153aed603e15b7c7c50ee13");
        let k = mask_key(&net, &obf(), Dir::To, &salt);
        assert_eq!(hex::encode(&keystream(&k, 16)), "465a4533e297e694061ded909b6cc21a");
    }

    #[test]
    fn a_handshake_header_masks_to_the_spec_bytes() {
        // "A HANDSHAKE header 65 33 6b 01 40 masked with the public-network dir
        // 0x00 stream is c7 cf 71 79 5a."
        let salt = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let k = mask_key(&[], &obf(), Dir::To, &salt);
        let mut hdr = [0x65, 0x33, 0x6b, 0x01, 0x40];
        xor_in_place(&mut hdr, &keystream(&k, 5));
        assert_eq!(hex::encode(hdr), "c7cf71795a");
    }

    #[test]
    fn the_whole_handshake_datagram_matches_the_spec() {
        // vectors-v1.md § Whole datagrams — HANDSHAKE, dir 0x00, pad_len 3.
        let salt: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
        let pad = [0xaa, 0xbb, 0xcc];
        let body = hex("c30102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021222324252627");
        let got = seal(&[], &obf(), Dir::To, &salt, Kind::Handshake, &pad, &body);
        assert_eq!(
            hex::encode(&got),
            "0102030405060708c7cf7179594074fb6e1a0f2d1517dd0fc6ac011ab50118d11530787ba50a25e1c3b67728c5e44ded1e3831c44199cce8"
        );
    }

    #[test]
    fn the_two_fragment_datagrams_match_the_spec() {
        // FRAGMENT, piece 0 of 2, msg_id 5c, frag 02, salt 1112131415161718.
        let salt: [u8; 8] = [0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18];
        let body = hex("5c02c30102030405060708090a0b0c0d0e");
        let got = seal(&[], &obf(), Dir::To, &salt, Kind::Fragment, &[0xdd, 0xee], &body);
        assert_eq!(
            hex::encode(&got),
            "11121314151617187465c88fdaad03a9b0d3143a5d81e2e0c07e666be20cccf3"
        );

        let salt: [u8; 8] = [0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28];
        let body = hex("5c120f101112131415161718191a1b1c1d1e1f2021222324252627");
        let got = seal(&[], &obf(), Dir::To, &salt, Kind::Fragment, &[], &body);
        assert_eq!(
            hex::encode(&got),
            "2122232425262728f46df8f16fb1babe6be0094bff77f58100c67e8956f37dc665d51fade09f5560"
        );
    }

    #[test]
    fn a_data_datagram_masks_only_its_header_and_first_64_bytes() {
        // vectors-v1.md § Whole datagrams — DATA. "Of the DATA datagram 71 bytes
        // are masked: the 5 of the header, the 2 of the padding and the first 64
        // of the packet. Its last 16 bytes are the packet's own."
        let salt: [u8; 8] = [0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38];
        let pad = [0xf0, 0x0f];
        let body = hex(
            "400102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
        );
        let got = seal(&[], &obf(), Dir::From, &salt, Kind::Data, &pad, &body);
        let want = "313233343536373859688f3efab84209604dd4fd78a27e225d9ee2a2a657f09908f07d24c828bba0d4f507ad8a6023682e43353f3168ba6744fbaf11f4265723f45897db07a553529bb86c05f5e723404142434445464748494a4b4c4d4e4f";
        assert_eq!(hex::encode(&got), want);
        // the last 16 bytes really are the packet's own
        assert_eq!(&got[got.len() - 16..], &body[body.len() - 16..]);
    }

    #[test]
    fn a_probe_datagram_matches_the_spec() {
        let salt: [u8; 8] = [0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48];
        let body = hex("a1a2a3a4a5a6a7a8");
        let got = seal(&[], &obf(), Dir::To, &salt, Kind::Probe, &[0x99], &body);
        assert_eq!(hex::encode(&got), "414243444546474860859be56816b55f2f5d527512f3");
    }

    #[test]
    fn every_sealed_datagram_round_trips() {
        let cases: [(u8, Kind, &[u8], &str); 4] = [
            (0x00, Kind::Handshake, &[0xaa, 0xbb], "c30102"),
            (0x01, Kind::Data, &[], "4001"),
            (0x00, Kind::Fragment, &[0x01], "5c02aabb"),
            (0x00, Kind::Probe, &[0x99], "a1a2a3a4a5a6a7a8"),
        ];
        for (dir, kind, pad, body_hex) in cases {
            let dir = if dir == 0 { Dir::To } else { Dir::From };
            let salt = [7u8; 8];
            let body = hex(body_hex);
            let dg = seal(&[], &obf(), dir, &salt, kind, pad, &body);
            let back = parse(&[], &obf(), dir, &dg).expect("round trip");
            assert_eq!(back.kind, kind);
            assert_eq!(back.pad, pad);
            assert_eq!(back.body, body);
        }
    }

    #[test]
    fn the_wrong_direction_does_not_parse() {
        // A datagram masked for one direction cannot be read in the other: the
        // magic will not come out. This is what stops a reflection.
        let salt = [9u8; 8];
        let dg = seal(&[], &obf(), Dir::To, &salt, Kind::Probe, &[], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert!(parse(&[], &obf(), Dir::From, &dg).is_none());
    }

    #[test]
    fn another_network_does_not_unmask() {
        let salt = [9u8; 8];
        let net = net_id(Some(b"ed3k test"));
        let dg = seal(&net, &obf(), Dir::To, &salt, Kind::Probe, &[], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert!(parse(&[], &obf(), Dir::To, &dg).is_none(), "public net must not read it");
        assert!(parse(&net, &obf(), Dir::To, &dg).is_some());
    }

    #[test]
    fn the_wrong_obf_id_does_not_unmask() {
        let mut other = obf();
        other[0] ^= 0xff;
        let dg = seal(&[], &obf(), Dir::To, &[1u8; 8], Kind::Probe, &[], &[0u8; 8]);
        assert!(parse(&[], &other, Dir::To, &dg).is_none());
    }

    #[test]
    fn a_short_or_truncated_datagram_is_dropped_not_panicked() {
        assert!(parse(&[], &obf(), Dir::To, &[]).is_none());
        assert!(parse(&[], &obf(), Dir::To, &[0u8; 12]).is_none());
        let dg = seal(&[], &obf(), Dir::To, &[1u8; 8], Kind::Fragment, &[1, 2, 3], &[9u8; 20]);
        for cut in 1..dg.len() {
            let _ = parse(&[], &obf(), Dir::To, &dg[..cut]); // must not panic
        }
    }

    #[test]
    fn a_sender_never_emits_a_forbidden_salt_prefix() {
        // The rule is on the sender (a receiver does not check), so pin it where
        // a sender would use it.
        for b in FORBIDDEN_SALT0 {
            assert!(is_forbidden_salt(&[b, 0, 0, 0, 0, 0, 0, 0]));
        }
        assert!(!is_forbidden_salt(&[0x00; 8]));
    }
}

