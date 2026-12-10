//! The login sequence the spec's packet index implies: `0x02` then wait for `0x03`.
//!
//! The two ways this goes wrong silently are both about the reply: a failure counted as success,
//! and any other message read as registration. A client that does either believes it is logged in
//! while every subsequent request is refused.

use p2pwire_opennap::{LoginProgress, LoginState, PacketType};

fn state() -> LoginState {
    LoginState::new("3.1", "alice", "deadbeef", 6699)
}

#[test]
fn the_login_line_is_version_port_hash() {
    let p = state().next().expect("a login to send");
    assert_eq!(p.kind, PacketType::LoginRequest);
    assert_eq!(p.kind.as_u16(), 2, "the spec's login request code");
    assert_eq!(p.data, b"3.1 6699 deadbeef", "space separated, in order");
}

#[test]
fn an_acknowledge_registers_and_an_error_does_not() {
    assert_eq!(
        state().on_reply(PacketType::LoginAcknowledge, b""),
        LoginProgress::Registered
    );
    assert_eq!(
        state().on_reply(PacketType::LoginError, b"  bad password \n"),
        LoginProgress::Failed("bad password".into()),
        "the reason is trimmed, and the state is failed"
    );
}

#[test]
fn any_other_message_is_not_registration() {
    // A server that says anything else at all has not acknowledged; the state stays sent.
    for kind in [
        PacketType::ChatMessage,
        PacketType::SearchRequest,
        PacketType::LoginRequest,
        PacketType::Disconnect,
    ] {
        assert_eq!(
            state().on_reply(kind, b"whatever"),
            LoginProgress::SentLogin,
            "{kind:?} is not an acknowledge"
        );
    }
}

#[test]
fn the_state_keeps_the_user_it_was_built_with() {
    assert_eq!(state().user(), "alice", "not the hash, not the version");
}
