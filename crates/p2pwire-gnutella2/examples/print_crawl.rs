
use p2pwire_gnutella2::{CrawlAnswer, CrawlNode, CrawlRequest, Packet};
fn main() {
    let req = CrawlRequest { leaves: true, names: true, gps: true, ext: false };
    for b in req.to_packet().encode().unwrap() { print!("{b:02x}"); }
    println!();
    let answer = CrawlAnswer {
        this_node: CrawlNode { addr: [198,51,100,1], port: 6346, is_hub: true, leafs: Some(7), nick: Some("me".into()), gps: None },
        nodes: vec![],
    };
    let wire = answer.to_packet().encode().unwrap();
    let (p, _) = Packet::parse(&wire, false).unwrap();
    println!("selftype_len={}", p.children[0].payload.len() + p.children[0].children.iter().map(|c| c.payload.len() + c.name.len() + 2).sum::<usize>());
    for b in wire { print!("{b:02x}"); }
    println!();
}
