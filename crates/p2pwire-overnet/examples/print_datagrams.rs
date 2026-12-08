//! Print the datagrams this crate encodes, one `name hex` line each, so they can
//! be diffed against a second transcription of MLDonkey's writer.
//!
//! `cargo run --offline -p p2pwire-overnet --example print_datagrams`

use p2pwire_overnet::{encode_datagram, Message, Peer};

fn peer(kind: u8) -> Peer {
    Peer { md4: [0x11; 16], ip: [10, 0, 0, 7], port: 40000, kind }
}

fn hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    let md = |b: u8| [b; 16];
    let cases: Vec<(&str, Message)> = vec![
        ("Connect", Message::Connect(peer(3))),
        ("ConnectReply[]", Message::ConnectReply(vec![])),
        ("ConnectReply[2]", Message::ConnectReply(vec![peer(3), peer(4)])),
        ("Publicize", Message::Publicize(peer(0))),
        ("Publicized", Message::Publicized),
        ("Search", Message::Search { kind: 7, md4: md(0x33) }),
        ("SearchReply[2]", Message::SearchReply { md4: md(0x22), peers: vec![peer(3), peer(4)] }),
        ("GetSearchResults", Message::GetSearchResults { md4: md(0x44), kind: 0, min: 1, max: 300 }),
        ("NoResult", Message::NoResult(md(0x66))),
        ("Published", Message::Published(md(0xAB))),
        ("Unknown21", Message::Unknown21(peer(1))),
        ("FirewallConnection", Message::FirewallConnection { md4: md(0x55), port: 4662 }),
        ("FirewallConnectionAck", Message::FirewallConnectionAck(md(0x77))),
        ("FirewallConnectionNack", Message::FirewallConnectionNack(md(0x78))),
        ("GetMyIp", Message::GetMyIp { port: 65535 }),
        ("GetMyIpResult", Message::GetMyIpResult { ip: [192, 168, 1, 20] }),
        ("GetMyIpDone", Message::GetMyIpDone),
        ("PeerNotFound", Message::PeerNotFound(peer(2))),
    ];
    for (name, m) in cases {
        println!("{name} {}", hex(&encode_datagram(&m)));
    }
}
