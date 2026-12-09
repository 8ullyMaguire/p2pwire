//! The greeting is one-sided: the listener takes the nickname and never answers.
//!
//! `P2PListener$Peer.setPeerId` rejects ignored peers, stores the name, finds or creates a
//! `P2PConnection`, fills the connection's `ip` and `port` from the socket, calls `setPeer` and
//! `ConnectionManager.setConnected`, then returns — with no write of any kind. So a Filetopia
//! conversation begins with one string travelling one way, and the listener's own nickname is
//! never sent on that connection.
//!
//! The disassembly is committed as a fixture because this claim is about an absence, and an
//! absence is only checkable against the artefact.

/// The committed disassembly of `P2PListener$Peer.setPeerId`.
const SETPEERID: &str = include_str!("fixtures/peer_setpeerid.txt");

fn body() -> &'static str {
    // Skip the leading comment block.
    let start = SETPEERID.find("private void setPeerId").expect("the method");
    &SETPEERID[start..]
}

#[test]
fn the_listener_never_writes_anything_in_setpeerid() {
    let b = body();
    for forbidden in [
        "NIOSocket.write",
        "P2PPacketWriter",
        "Socket.write",
        "getBytes",
        "Cipher",
        "Header",
        "connectionOpened",
    ] {
        assert!(!b.contains(forbidden), "setPeerId must not call {forbidden}");
    }
}

#[test]
fn it_records_the_name_the_socket_address_and_the_connection_then_returns() {
    let b = body();
    assert!(b.contains("Field peerID:Ljava/lang/String;"), "stores the name");
    assert!(b.contains("NIOSocket.getIp"), "takes the address from the socket");
    assert!(b.contains("NIOSocket.getPort"), "and the port");
    assert!(b.contains("setPeer"), "attaches the listener side");
    assert!(b.contains("ConnectionManager.setConnected"), "and marks it connected");
    // The last instruction is the return: nothing follows the bookkeeping.
    let tail = b.rsplit("\n").nth(1).expect("a last line");
    assert!(tail.trim().ends_with("return"), "the method ends by returning: {tail:?}");
    assert_eq!(b.matches("\n").count() > 0, true);
}

#[test]
fn the_identity_is_whatever_the_peer_claimed() {
    // The nickname is the peer's own word for itself: the listener never verifies it against
    // anything, and `isIgnored` is consulted on the field *before* assignment, so the check at
    // offset 25-32 sees `null`. A peer can therefore present any name, including one it is
    // blocked under, and the block-by-name check will not fire on the first packet.
    let b = body();
    assert!(b.contains("Contacts.isIgnored"));
    let assign = b.find("putfield      #4                  // Field peerID").expect("the assign");
    let check = b.find("isIgnored").expect("the check");
    assert!(check < assign, "isIgnored runs before the name is stored");
}

#[test]
fn this_crate_adds_nothing_after_the_greeting_because_the_client_adds_nothing() {
    // A one-way greeting means the crate's handshake ends at `greeting`: there is no reply to
    // parse, so a caller that awaits one would deadlock against a real client.
    let g = p2pwire_filetopia::handshake::greeting("alice").expect("greeting");
    assert_eq!(g, b"alice");
    assert_eq!(p2pwire_filetopia::handshake::parse_greeting(&g).expect("parse"), "alice");
}
