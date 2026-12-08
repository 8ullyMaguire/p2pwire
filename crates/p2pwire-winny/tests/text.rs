//! Tag 17: a NUL-terminated text body, variable length.
//!
//! ```text
//! /* mf_CMainControl_1400, 71/CMainControl.cpp:9885 — the writer */
//! local_02[0] = 17;              // into a char local_02[1024]
//! strcpy(local_00, arg_0);
//! ... mf_CMainControl_0370(local_01, local_02, strlen(arg_0) + 1);   // tag + text + NUL
//!
//! /* the dispatcher, :4219 — the reader */
//! if (! (local_04!=17||local_03<128) ) {
//!     const char *tmp = ((struct_wk_0780 *)gbuf_recvbuf)->data;
//!     memcpy(gbuf_recvbuf, tmp, local_03);    // overlapping: reads from the same buffer
//!     *(gbuf_recvbuf+local_03) = 0;            // one byte past what the guard checked
//!     mf_CMainControl_1390(arg_0, gbuf_recvbuf);
//! }
//! ```
//!
//! Three things to state rather than tidy:
//!
//! * **The guard is a floor, not a length.** `local_03 < 128` admits anything from 128
//!   bytes upward; the text is delimited by its own NUL, not by the count.
//! * **The terminator lands one byte past the checked length.** `*(gbuf+local_03)=0`
//!   writes at the first index the guard does not cover, so a message of exactly 128 bytes
//!   has a byte written beyond what was validated.
//! * The `memcpy` overlaps its source (both are `gbuf_recvbuf`), which `memmove` would be
//!   needed for; for a forward copy from a higher or equal address this happens to work,
//!   and the test below pins the resulting bytes rather than claiming the call is safe.

use p2pwire_winny::text::{Text, MAX_TEXT, MIN_GUARD, TAG};

#[test]
fn the_writer_sends_the_tag_and_the_text_and_no_terminator() {
    // `mf_CMainControl_0370(..., strlen(arg_0)+1)` copies the tag plus the text; the NUL the
    // `strcpy` put after it is never sent. "hello" is six bytes on the wire.
    let t = Text { body: b"hello".to_vec() };
    let w = t.encode();
    assert_eq!(w, b"\x11hello".to_vec());
    assert_eq!(w.len(), 6, "tag plus five bytes of text");
    assert_eq!(*w.last().expect("non-empty"), b'o', "the last byte is the text, not a NUL");
    assert_eq!(TAG, 17);
    assert_eq!(MIN_GUARD, 128, "the guard's floor, counted including the tag");
}

#[test]
fn the_guard_is_a_floor_so_short_text_is_refused_and_long_text_is_not() {
    // 128 is the smallest body the dispatcher will hand to the handler.
    assert!(Text { body: vec![b'x'; 126] }.encode().len() < MIN_GUARD, "127 bytes total is below the floor");
    let long = Text { body: vec![b'x'; 300] };
    let w = long.encode();
    assert!(w.len() > MIN_GUARD, "300 bytes of text passes the floor");
    assert_eq!(w[0], 17);
    assert_eq!(*w.last().expect("non-empty"), b'x', "still no terminator, even at length");
    assert_eq!(Text::parse(&w).expect("parse").body.len(), 300);
}

#[test]
fn the_text_is_delimited_by_the_length_and_not_by_a_nul() {
    // The message carries no terminator, so the count is the only delimiter. A NUL inside
    // the text is a byte of the text, not an end — the receiver's `strcpy`-side reading of it
    // would stop there, which is a divergence the crate records rather than reproduces.
    let mut w = vec![b'z'; 140];
    w[0] = 17;
    w[20] = 0;
    let parsed = Text::parse(&w).expect("parse");
    assert_eq!(parsed.body.len(), 139, "everything after the tag, NUL included");
    assert_eq!(parsed.body[19], 0);
    // An empty text is the shortest message the guard would still drop: one byte, the tag.
    let empty = Text { body: Vec::new() }.encode();
    assert_eq!(empty, vec![17]);
    assert!(Text::parse(&empty).is_err(), "below the floor");
    // A zero-byte input has no tag at all: refused as truncated, and refused before any
    // indexing, so the empty case cannot be mistaken for an empty text.
    assert!(matches!(
        Text::parse(&[]),
        Err(p2pwire_winny::WinnyError::Truncated { need: 1, got: 0 })
    ));
}

#[test]
fn a_body_shorter_than_the_floor_is_refused_by_the_crate() {
    let short = Text { body: b"hi".to_vec() }.encode();
    assert!(short.len() < MIN_GUARD);
    // The artefact's guard would drop this before the handler; the crate says so as an error
    // rather than by silently accepting it.
    // `strlen("hi") + 1` is the length the writer passes, so the message is three bytes.
    assert_eq!(short.len(), 3);
    assert!(matches!(
        Text::parse(&short),
        Err(p2pwire_winny::WinnyError::BelowGuard { need: 128, got: 3 })
    ));
}

#[test]
fn a_text_longer_than_the_writer_s_buffer_is_refused() {
    // The writer's `char local_02[1024]` holds the tag and a `strcpy` of the text, so the
    // text cannot be longer than 1022 bytes. MAX_TEXT is that bound minus the terminator.
    assert_eq!(MAX_TEXT, 1022);
    let fits = Text { body: vec![b'a'; MAX_TEXT] };
    assert_eq!(fits.encode().len(), MAX_TEXT + 1, "tag plus text");
    assert_eq!(fits.encode().len() + 1, 1024, "and the strcpy's terminator still fits the buffer");
    let over = Text { body: vec![b'a'; MAX_TEXT + 1] };
    assert!(over.encode_checked().is_err(), "one byte past the writer's buffer");
    assert!(fits.encode_checked().is_ok());
}

#[test]
fn the_round_trip_holds_at_the_boundaries() {
    for n in [0usize, 1, 126, 127, 128, 1022] {
        let t = Text { body: vec![b'q'; n] };
        let w = t.encode();
        assert_eq!(w.len(), n + 1, "tag and text, no terminator");
        // The guard counts the tag, so 127 bytes of text (a 128-byte message) is the
        // shortest that reaches a handler.
        if n >= 127 {
            assert_eq!(Text::parse(&w).expect("parse").body.len(), n);
        } else {
            assert!(Text::parse(&w).is_err(), "{n} bytes is below the floor");
        }
    }
}

#[test]
fn a_foreign_tag_is_refused() {
    let mut w = Text { body: b"x".to_vec() }.encode();
    w[0] = 12;
    assert!(matches!(Text::parse(&w), Err(p2pwire_winny::WinnyError::WrongTag { .. })));
}
