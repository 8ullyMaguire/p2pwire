//! A single peer exchange against a real client, run by hand from the gate script.
//!
//! The library describes the wire and stays generic over `Read + Write`; this file is the adapter
//! that gives it a socket, because a gate has to talk to something that is not us. It is an
//! example on purpose: the product owns dialing (`ArchiveNet`), and nothing here is a second
//! implementation of a protocol rule - every byte goes through `session`/`transfer`/`v2`.
//!
//! Usage:
//!   interop <addr> <infohash-hex-40> <v2hash-hex-64|-> <piece_length> <total_len> <data_file> <we_have> <want> <root_hex>
//!
//! It dials `addr`, offers `we_have` (comma-separated piece indices), asks for every block of
//! `want`, verifies the assembled piece against `root_hex` (the root the *torrent* carries), and
//! answers any request the peer makes of a piece it was told we hold. It exits 0 only when a
//! piece arrived and verified **and** at least one block was served - one direction is not the
//! gate.

use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use p2pwire_bittorrent::metainfo::InfoHashes;
use p2pwire_bittorrent::session::{self, Session};
use p2pwire_bittorrent::v2;
use p2pwire_bittorrent::wire::{Message, Reserved, Handshake};

const BLOCK: u32 = 16 * 1024;

fn hex32(s: &str) -> [u8; 32] {
	let mut out = [0u8; 32];
	let b: Vec<u8> = (0..s.len() / 2)
		.map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("hex"))
		.collect();
	assert_eq!(b.len(), 32, "a root is 32 bytes");
	out.copy_from_slice(&b);
	out
}

fn hex20(s: &str) -> [u8; 20] {
	let b: Vec<u8> = (0..s.len() / 2)
		.map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("hex"))
		.collect();
	assert_eq!(b.len(), 20, "an infohash is 20 bytes");
	let mut out = [0u8; 20];
	out.copy_from_slice(&b);
	out
}

fn bitfield_msg(have: &[u32], pieces: u32) -> Message {
	let mut bits = vec![0u8; pieces.div_ceil(8) as usize];
	for p in have {
		bits[(*p / 8) as usize] |= 0x80 >> (p % 8);
	}
	Message::Typed {
		id: session::id::BITFIELD,
		payload: bits,
	}
}

fn pieces_from_bitfield(payload: &[u8], pieces: u32) -> Vec<u32> {
	(0..pieces)
		.filter(|p| payload.get((p / 8) as usize).is_some_and(|b| b & (0x80 >> (p % 8)) != 0))
		.collect()
}

fn main() {
	let a: Vec<String> = std::env::args().skip(1).collect();
	assert_eq!(a.len(), 9, "addr infohash v2hash piece_length total_len data_file we_have want root");
	let addr = &a[0];
	let info_hash = hex20(&a[1]);
	// The torrent's other wire name. A hybrid torrent's peer may answer with the truncated form
	// of this hash instead of the v1 hash, which is what qBittorrent does.
	let info_hash_v2 = if a[2] == "-" { None } else { Some(hex32(&a[2])) };
	let piece_length: u32 = a[3].parse().expect("piece_length");
	let total_len: u64 = a[4].parse().expect("total_len");
	let data_path = &a[5];
	let we_have: Vec<u32> = if a[6].is_empty() {
		Vec::new()
	} else {
		a[6].split(',').map(|s| s.parse().expect("piece index")).collect()
	};
	let want: u32 = a[7].parse().expect("want");
	let root = hex32(&a[8]);

	let pieces = total_len.div_ceil(piece_length as u64) as u32;
	let mut file = std::fs::File::open(data_path).expect("data file");

	let sock_addr = addr.to_socket_addrs().expect("addr").next().expect("addr");
	let stream = TcpStream::connect(sock_addr).expect("connect");
	stream.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
	stream.set_nodelay(true).ok();

	let ours = Handshake {
		reserved: Reserved::EXTENSION.union(Reserved::V2),
		info_hash,
		peer_id: *b"-AN0001-archivenet01",
	};
	let info = InfoHashes {
		v1: Some(info_hash),
		v2: info_hash_v2,
	};
	let mut s = Session::connect(stream, ours, &info).expect("handshake");
	println!(
		"HANDSHAKE peer_id={} reserved={:02x?} extensions={} v2={}",
		String::from_utf8_lossy(&s.peer().peer_id).trim_end_matches('\0'),
		s.peer().reserved.0,
		s.peer().reserved.supports_extensions(),
		s.peer().reserved.supports_v2()
	);

	s.send(&bitfield_msg(&we_have, pieces)).expect("bitfield");
	s.send(&session::interested()).expect("interested");

	// Long enough for a client to come back for every piece of a small torrent, including the
	// short tail - the piece whose padding rule this exchange exists to test.
	let deadline = Instant::now() + Duration::from_secs(90);
	let mut peer_have: Vec<u32> = Vec::new();
	let mut buf = vec![0u8; piece_length as usize];
	let mut got = 0usize;
	let mut verified = false;
	let mut served_blocks = 0u32;
	// Blocks served per piece, not pieces touched: leaving a peer half a piece is not serving it,
	// and the on-disk check would then fail for a reason that is our own rudeness.
	let mut served_per_piece: Vec<(u32, u32)> = Vec::new();
	let piece_len_of = |i: u32| -> u32 {
		(total_len - i as u64 * piece_length as u64).min(piece_length as u64) as u32
	};
	let blocks_of = |i: u32| -> u32 { piece_len_of(i).div_ceil(BLOCK) };
	let mut requested = false;

	while Instant::now() < deadline {
		let m = match s.next_message() {
			Ok(m) => m,
			Err(session::SessionError::Io(e))
				if e.kind() == std::io::ErrorKind::WouldBlock
					|| e.kind() == std::io::ErrorKind::TimedOut =>
			{
				continue
			}
			Err(e) => {
				println!("STOP error={e:?}");
				break;
			}
		};
		match m {
			Message::KeepAlive => {}
			Message::Typed { id, payload } => match id {
				session::id::CHOKE => println!("PEER choke"),
				session::id::UNCHOKE => {
					println!("PEER unchoke");
					if !requested {
						requested = true;
						let len = (total_len - want as u64 * piece_length as u64).min(piece_length as u64) as u32;
						let mut begin = 0;
						while begin < len {
							let l = BLOCK.min(len - begin);
							s.send(&session::request(want, begin, l)).expect("request");
							begin += l;
						}
						println!("WE requested piece {want}");
					}
				}
				session::id::INTERESTED => {
					println!("PEER interested");
					s.send(&session::unchoke()).expect("unchoke");
					println!("WE unchoked the peer");
				}
				session::id::BITFIELD => {
					peer_have = pieces_from_bitfield(&payload, pieces);
					println!("PEER bitfield has {peer_have:?}");
				}
				session::id::HAVE => {
					if let Some(i) = session::parse_have(&Message::Typed { id, payload }) {
						println!("PEER have {i}");
						if !peer_have.contains(&i) {
							peer_have.push(i);
						}
					}
				}
				session::id::REQUEST => {
					if let Some((i, begin, l)) = session::parse_request(&Message::Typed { id, payload }) {
						if !we_have.contains(&i) {
							println!("PEER asked for piece {i} which we said we do not have; ignoring");
							continue;
						}
						let off = i as u64 * piece_length as u64 + begin as u64;
						let mut block = vec![0u8; l as usize];
						file.seek(SeekFrom::Start(off)).expect("seek");
						file.read_exact(&mut block).expect("read");
						s.send(&session::piece(i, begin, &block)).expect("piece");
						served_blocks += 1;
						match served_per_piece.iter_mut().find(|(p, _)| *p == i) {
							Some((_, n)) => *n += 1,
							None => served_per_piece.push((i, 1)),
						}
						println!("WE served piece {i} begin {begin} len {l}");
					}
				}
				session::id::PIECE => {
					if let Some((i, begin, data)) = session::parse_piece(&Message::Typed { id, payload }) {
						let at = begin as usize;
						if i == want && at + data.len() <= buf.len() {
							buf[at..at + data.len()].copy_from_slice(data);
							got = got.max(at + data.len());
							println!("PEER piece {i} begin {begin} len {}", data.len());
						}
					}
				}
				other => println!("PEER message id {other} len {}", payload.len()),
			},
		}
		if got > 0 && !verified {
			let len = (total_len - want as u64 * piece_length as u64).min(piece_length as u64) as usize;
			if got >= len {
				let computed = v2::piece_root(&buf[..len], piece_length as usize);
				verified = computed == root;
				println!(
					"WE assembled piece {want} ({len} bytes) root={} expected={} {}",
					computed.iter().map(|b| format!("{b:02x}")).collect::<String>(),
					a[8],
					if verified { "VERIFIED" } else { "MISMATCH" }
				);
			}
		}
		let all_served = !we_have.is_empty()
			&& we_have.iter().all(|i| {
				served_per_piece
					.iter()
					.find(|(p, _)| p == i)
					.is_some_and(|(_, n)| *n >= blocks_of(*i))
			});
		if verified && all_served {
			break;
		}
	}

	println!("SUMMARY verified={verified} served={served_per_piece:?} wanted={we_have:?} served_blocks={served_blocks} peer_have={peer_have:?}");
	// Keep the socket alive briefly so the peer can finish writing our blocks to disk.
	let mut raw = s.into_inner();
	let _ = raw.flush();
	std::thread::sleep(Duration::from_millis(500));

	let all_served = !we_have.is_empty()
		&& we_have.iter().all(|i| {
			served_per_piece
				.iter()
				.find(|(p, _)| p == i)
				.is_some_and(|(_, n)| *n >= blocks_of(*i))
		});
	if verified && all_served {
		println!("GATE=BOTH_DIRECTIONS");
	} else {
		println!("GATE=INCOMPLETE");
		std::process::exit(1);
	}
}
