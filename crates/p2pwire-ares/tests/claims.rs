//! What this crate claims about Ares, and what proves each claim.
//!
//! The artefact is Ares Galaxy's own source, read from
//! <https://github.com/CWBudde/AresGalaxy> (a maintained fork; `aresgalaxy/ares` and
//! `aresgalaxy/ares-src` both return 404, and aresgalaxy.sourceforge.net no longer serves source).
//! The relevant units are `thread_supernode.pas`, `helper_strings.pas` and `const_commands.pas`.
//!
//! Ares is not installed here, so nothing is Measured against a live peer: the vectors are Derived
//! from the source that writes and reads the bytes.

use p2pwire_core::evidence::{Claim, Evidence, Tier};

#[test]
fn ares_claims_are_backed_by_ares_galaxys_source() {
    let claims = vec![
        Claim::new(
            "ares.header_layout",
            "a frame starts with a 3-byte header: a little-endian uint16 payload length then a \
             command byte",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "thread_supernode.pas receiveSupernode: 'if sup.bytes_in_header<3' reads exactly 3 \
             bytes, then 'move(sup.header_in[0],len_wanted,2)' and 'sup.header_in[2]' is the \
             command; helper_strings.pas int_2_word_string is 'move(numero,Result[1],2)' of a Word, \
             i.e. host order - little-endian",
        ))
        .with(Evidence::probe(
            "the_header_is_a_little_endian_length_then_a_command_byte. Reading or writing the \
             length big-endian is caught in both directions",
        )),
        Claim::new(
            "ares.length_counts_payload_only_plaintext",
            "in plaintext mode the declared length is the payload's length: an empty payload \
             declares 0 and the frame is still 3 bytes",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "send_back's noCrypt path: 'int_2_word_string(length(out_buffer_global)) + chr(cmd) + \
             out_buffer_global'; receiveSupernode compares len_wanted against the accumulated \
             payload, not the payload plus the command",
        ))
        .with(Evidence::probe(
            "the_length_counts_the_payload_only",
        )),
        Claim::new(
            "ares.encrypted_length_disagrees",
            "the encrypted path declares payload + 2 because two check bytes sit between the \
             command and the ciphertext - so the length word alone does not say where the payload \
             starts",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "send_back's encrypting path: 'lento := length(out_buffer_global); lenpkt := lento+5; \
             lencon := lento+2;' then 'move(lencon,str[1],2); str[3] := chr(cmd); str[4] := \
             byte1_ransendchr[1]; str[5] := byte1_ransendchr2[1]', after which the xor cipher \
             writes from str[6+]. Note lenpkt=lento+5 is the whole frame: 2 length + 1 cmd + 2 \
             check bytes + payload",
        ))
        .with(Evidence::probe(
            "the_encrypted_mode_declares_two_more_than_the_plaintext_mode and \
             a_plaintext_frame_is_not_silently_accepted_as_encrypted - the latter shows a mode \
             misread shifts the payload by two, which is why the mode is a parameter rather than \
             inferred",
        )),
        Claim::new(
            "ares.command_vocabulary",
            "the command byte is the protocol's vocabulary, and these values are the source's",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "const_commands.pas: MSG_CLIENT_LOGIN_REQ=0, MSG_CLIENT_CHAT_NEWPUSHNOCRYPT=6, \
             MSG_CLIENT_ADD_SEARCH_NEW=9, MSG_CLIENT_ENDOFSEARCH=12, \
             MSG_CLIENT_ADD_SEARCH_NEWUNICODE=13, MSG_CLIENT_BROWSE_REQ=71, \
             MSG_CLIENT_CHAT_NEWPUSH=73",
        ))
        .with(Evidence::probe(
            "the_command_bytes_match_const_commands",
        )),
        Claim::new(
            "ares.uint16_ceiling",
            "the length is a uint16, so a payload above 65535 is refused on the encode side rather \
             than wrapped; the encrypted form's ceiling is two lower",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "int_2_word_string's parameter is a Word (0..65535) and the move copies 2 bytes, so a \
             larger length would silently truncate",
        ))
        .with(Evidence::probe(
            "a_payload_larger_than_a_uint16_is_refused_before_it_is_written checks both modes at \
             their exact boundaries; dropping either cap is caught",
        )),
        Claim::new(
            "ares.what_is_not_here",
            "UNVERIFIED, not implemented: the a1 cipher and the 52845/22719 chained xor, the \
             supernode handshake that derives the per-connection seeds, the compressed-stream \
             variant parse_supernode_decompressed_stream, UDP transfer, and every command's payload \
             layout. Nothing is Measured against a running Ares node - it is not installed here and \
             upstream distributes binaries only.",
            Tier::Unverified,
        ),
    ];

    for c in &claims {
        c.validate()
            .unwrap_or_else(|e| panic!("claim {} violates the evidence rule: {e}", c.id));
    }

    let unverified: Vec<&str> = claims
        .iter()
        .filter(|c| c.tier == Tier::Unverified)
        .map(|c| c.id.as_str())
        .collect();
    assert_eq!(unverified, vec!["ares.what_is_not_here"]);
}
