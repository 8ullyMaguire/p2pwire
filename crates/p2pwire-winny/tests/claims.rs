//! What this crate claims about Winny, and what proves each claim.
//!
//! Winny's source was never published and the author is dead; the client is
//! closed. The artefact is **`loadletter/Winny-p2p`, revision 0.1** — a C++
//! reimplementation of Winny 2.x (6.6 / 7.0 / 7.1) written from technical
//! analysis. Its own readme (Shift-JIS) states that it aims to produce a binary
//! broadly matching the original, that it is not the original source, and that
//! regions remain unknown. So the tier of everything below is **DERIVED from a
//! reimplementation**, never MEASURED: no Winny node was contacted, and this
//! project has no original binary to compare against.
//!
//! The functions cited are in `71/CHost.cpp` of that repository.
//!
//! This crate covers Winny's **transport** only: the preamble, the stream cipher
//! and the length framing. Its message bodies are a separate step.

use p2pwire_core::evidence::{Claim, Evidence, Tier};

#[test]
fn winny_claims_are_backed_by_a_reimplementation() {
    let claims = vec![
        Claim::new(
            "winny.preamble",
            "each direction opens with six plaintext bytes: two random bytes, then the \
             four-byte seed",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "CHost::mf_CHost_0160, first send: '*(m_pSendbuf+m_buflen_sendbuf++)=(char)(rand()%256);' \
             twice, then 'memcpy(m_pSendbuf+m_buflen_sendbuf,m_cryptseed_send,4)'; the receive \
             side agrees, taking the seed from 'gbuf20000_r1+2' and passing 'gbuf20000_r1+6, \
             local_01+-6' on",
        ))
        .with(Evidence::probe(
            "a_direction_opens_with_two_random_bytes_then_the_four_byte_seed and \
             the_decoder_consumes_its_preamble_exactly_once; reordering filler and seed, shrinking \
             the preamble to four bytes, and decrypting the preamble are all caught",
        )),
        Claim::new(
            "winny.stream_cipher_is_rc4",
            "the payload stream is RC4 keyed by the direction's four-byte seed",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "CHost::mf_CHost_0060 fills 'm_recvtable_[i] = i', repeats the key over 256 bytes, then \
             'm_recvtablewk1_ += key[i] + S[i]; swap(S[i], S[m_recvtablewk1_])' — the RC4 KSA; \
             mf_CHost_0070 is the PRGA 'i+=1; j+=S[i]; swap; return S[S[i]+S[j]]'; mf_CHost_0080 \
             XORs it over the data. mf_CHost_0030/0040/0050 are the same three for the send side",
        ))
        .with(Evidence::probe(
            "rc4_matches_the_classic_known_answer pins key \"Key\" / plaintext \"Plaintext\" -> \
             bb f3 16 e8 d9 40 af 0a d3; dropping S[i] from the KSA, dropping the swap, not \
             advancing i, and returning S[i] instead of S[S[i]+S[j]] are each caught",
        )),
        Claim::new(
            "winny.seed_is_a_c_string",
            "the RC4 key is the seed **up to its first zero byte**, because the reference takes the \
             key length from `strlen`; a seed starting with zero is a zero-length key",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "CHost::mf_CHost_0060 and mf_CHost_0030 both open with 'local_00=strlen(arg_0)', and \
             the caller writes the terminator first: 'memcpy(local_05,gbuf20000_r1+2,4); \
             *(local_05+4)=0;'",
        ))
        .with(Evidence::probe(
            "a_seed_containing_a_zero_is_truncated_at_that_byte proves [0x11,0x00,0x33,0x44] keys \
             identically to [0x11] and that [0x00,..] keys identically to [0x00]; ignoring the zero \
             is caught",
        )),
        Claim::new(
            "winny.length_prefix",
            "the encrypted stream is repeated <u32 little-endian length><payload>, where the length \
             **excludes** its own four bytes",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "CHost::mf_CHost_0150: 'mf_CHost_0080(local_00,m_pRecvbuf,4); local_01=*(int *)local_00;' \
             then 'mf_CHost_0080(arg_0,m_pRecvbuf+4,local_01)' and 'm_buflen_recvbuf -= local_01+4'; \
             CHost::mf_CHost_0120 peeks the same way and tests 'len+4 <= m_buflen_recvbuf'",
        ))
        .with(Evidence::probe(
            "the_length_prefix_excludes_its_own_four_bytes and \
             a_declared_length_beyond_the_buffer_cap_is_refused; making the prefix count itself and \
             writing it big-endian are both caught",
        )),
        Claim::new(
            "winny.keystream_does_not_restart",
            "one RC4 state runs for the whole direction, so a later frame's bytes are not what a \
             fresh cipher would emit",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "the cipher state lives on CHost (m_recvtable_/m_recvtableptr_/m_recvtablewk1_) and only \
             mf_CHost_0060 re-schedules it, once per connection; mf_CHost_0150 never resets it, and \
             mf_CHost_0120's peek goes through mf_CHost_0090, which works on a copy of the state \
             ('for(local_00=0;local_00<256;local_00++) local_04[local_00]=m_recvtable_[local_00]') \
             precisely so that peeking does not consume keystream",
        ))
        .with(Evidence::probe(
            "the_keystream_is_continuous_across_messages_in_one_direction compares a continuous \
             second frame against a fresh one and proves the fresh decoder cannot read it; \
             restarting the cipher per frame is caught",
        )),
        Claim::new(
            "winny.directions_are_independent",
            "each direction has its own seed and its own cipher state, so a connection carries two \
             unrelated keystreams",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "the receive state is m_recvtable_/m_cryptseed_recv and the send state is \
             m_sendtable_/m_cryptseed_send - separate fields scheduled from separate seeds; \
             mf_CMainControl_0360 takes the peer's seed from the wire and mf_CHost_0160 generates \
             its own with mf_CHost_0030",
        ))
        .with(Evidence::probe(
            "each_direction_uses_its_own_seed decodes both directions and shows a crossed decoder \
             does not recover the other direction's payload",
        )),
        Claim::new(
            "winny.buffer_ceiling",
            "the receive buffer is capped at 0x00400000 bytes and one recv() reads at most 0x0001FFFC",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "CHost::mf_CHost_0100 and mf_CHost_0110 refuse to grow past 'm_allocsize_recvbuf<=0x00400000'; \
             mf_CMainControl_0360 calls 'recv(local_02,gbuf20000_r1,0x0001FFFC,0)'",
        ))
        .with(Evidence::probe(
            "a_declared_length_beyond_the_buffer_cap_is_refused asserts MAX_BUFFER and the refusal; \
             removing the check is caught",
        )),
        Claim::new(
            "winny.this_crate_is_stricter",
            "mf_CHost_0150 guards with `m_buflen_recvbuf >= local_01` (not `+ 4`) and its memcpy of \
             the remainder reads four bytes past the consumed payload; this crate requires \
             `len + 4 <= available` and never reads past the buffer",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "CHost::mf_CHost_0150: 'if(!(!(local_01>=arg_1||local_01<0)&&(int)m_buflen_recvbuf>=local_01))' \
             followed by 'memcpy(m_pRecvbuf,(m_pRecvbuf+4)+local_01,m_buflen_recvbuf-local_01)'",
        ))
        .with(Evidence::probe(
            "a_message_split_across_two_feeds_is_reassembled shows the strict path returns None rather \
             than reading short",
        )),
        Claim::new(
            "winny.one_mutant_is_equivalent",
            "the `keylen == 0` branch choosing the literal 0 instead of `seed[0]` cannot be caught, \
             because a zero-length key means `seed[0]` is 0",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "`keylen` is `seed.iter().position(|&b| b == 0)`, so `keylen == 0` implies `seed[0] == 0`; \
             the branch exists only to avoid a modulo by zero",
        ))
        .with(Evidence::probe(
            "the mutation round reports exactly this survivor and no other",
        )),
        Claim::new(
            "winny.what_is_not_here",
            "UNVERIFIED: no Winny node was contacted and the original binary was not available, so \
             every claim above rests on a third-party reimplementation whose own readme says it \
             approximates the original and still has unknown regions. Not implemented at all: the \
             message bodies (packet types, the RSA handshake, the key-exchange messages, the \
             32-byte-read abort seen at `arg_1 & 0xffff == 32`, the one-byte `31` error frame, and \
             the CRLF-delimited BBS path in `mf_CHost_0140`/`mf_CHost_0130`), the UDP node-discovery \
             layer, and whether Winny 1.x shares this transport.",
            Tier::Unverified,
        ),
        Claim::new(
            "winny.query_body_layout",
            "a query body is: a skipped lead byte, four flag bytes, a 32-bit word, a length-prefixed filename, eleven bytes, a byte-counted host list, then a 16-bit-counted key list whose records carry two masked addresses, a 16-byte hash and two short strings",
            Tier::Derived,
        )
        .with(Evidence::probe("loadletter/Winny-p2p 71/CQuery.cpp `CQuery::mf_CQuery_0080`, a wire deserialiser that walks the buffer with explicit widths — not `CKey.h`'s `//fr` offsets, which are a 32-bit process's memory layout"))
        .with(Evidence::probe("tests/query_body.rs, 8 tests; 12 mutants 12 caught 0 survived (scratch/winny_query_mutate.py)"))
        .with(Evidence::probe("scratch/winny_query_parse.py, a second transcription of mf_CQuery_0080, decodes the crate's 123-byte body and consumes all of it, agreeing on every field"))
        .with(Evidence::probe("NOT MEASURED: no Winny node has been contacted; the artefact is a reimplementation its own readme calls approximate")),

        Claim::new(
            "winny.query_filename_costs_length_plus_two",
            "a filename field is a one-byte length followed by length plus two bytes, and the reader advances by length plus two",
            Tier::Derived,
        )
        .with(Evidence::probe("71/CQuery.cpp mf_CQuery_0080 — `memcpy(m_sz_filename_, arg_0, filenamelen + 2)` then `arg_0 += 2 + filenamelen`"))
        .with(Evidence::probe("tests/query_body.rs::the_filename_field_costs_its_length_plus_two_bytes asserts the three-byte name \"abc\" occupies five bytes on the wire"))
        .with(Evidence::probe("mutant \"filename consumes len+1 on read\" is caught")),

        Claim::new(
            "winny.query_address_mask",
            "a peer address is written with its last three octets XORed with 94 and its first octet plain, and the mask is its own inverse",
            Tier::Derived,
        )
        .with(Evidence::probe("def.h:43 `ny_addrcrypter` — `(dest)->b1=(src).b1; (dest)->b2=(src).b2^94; ...b3^94; ...b4^94;` — and `ny_addrset` fixes b1..b4 as octets one to four. `mf_CQuery_0030` and `mf_CMainControl_0880` both apply it"))
        .with(Evidence::probe("tests/query_body.rs::a_peer_address_is_masked_with_94_on_its_last_three_octets — written the other way round at first, and both my fixture and my transcription shared the error, so neither could catch it; the macro in def.h did"))
        .with(Evidence::probe("NOT MEASURED: whether the receiver unmasks before use is not visible in this function, which stores the bytes as they arrive")),

        Claim::new(
            "winny.query_tag_and_indirect_record",
            "byte zero of a query is the constant tag 13, and a relayed key record is an address, its port, then six zero bytes — twelve bytes, the same length as the two-address form, so the forms are distinguished by value and never by length",
            Tier::Derived,
        )
        .with(Evidence::probe("71/CQuery.cpp mf_CQuery_0070 — `arg_0[0]=13;` and the `arg_1` branch's `memset(arg_0+local_00,0,6)`"))
        .with(Evidence::probe("tests/query_body.rs::the_lead_byte_is_the_message_tag_thirteen and ::an_indirect_record_zeroes_its_second_address_and_keeps_twelve_bytes"))
        .with(Evidence::probe("NOT MEASURED: the writer's NAT branches substitute the local address for the remote one, and which branch a real client takes is not observable here")),

        Claim::new(
            "winny.query_stale_key_drop_rule",
            "a key record whose m_flg_unk12 exceeds 4 is omitted from the body and excluded from the count that precedes the records",
            Tier::Derived,
        )
        .with(Evidence::probe("71/CQuery.cpp mf_CQuery_0070 — two passes: `if (... m_flg_unk12>4) continue;` counting into local_05, then writing only those"))
        .with(Evidence::probe("tests/query_body.rs::a_key_whose_flag_exceeds_four_is_dropped_from_the_body_but_counted_apart"))
        .with(Evidence::probe("mutant \"stale keys are written anyway\" is caught")),

        Claim::new(
            "winny.query_artefact_writer_reader_divergence",
            "the artefact's query writer emits a top-level filename as its length in bytes, while its own reader consumes length plus two — so the artefact cannot round-trip a query body it wrote, from the filename onward",
            Tier::Derived,
        )
        .with(Evidence::probe("71/CQuery.cpp mf_CQuery_0070 — `memcpy(arg_0+local_00,this,local_01)` where `local_01=strlen(...)`, then `local_00+=local_01`"))
        .with(Evidence::probe("71/CQuery.cpp mf_CQuery_0080 — `memcpy(..., filenamelen+2)` and `arg_0 += 2 + filenamelen`"))
        .with(Evidence::probe("scratch/winny_query_write.py, a transcription of the writer, builds 121 bytes for the fixture; scratch/winny_query_parse.py, a transcription of the reader, consumes 123 from the crate's body and agrees field by field. The crate's bytes are the writer's with two zeros at offset 24, the writer's own resume offset"))
        .with(Evidence::probe("tests/query_body.rs::the_artefacts_writer_and_reader_disagree_by_two_bytes asserts both resume offsets"))
        .with(Evidence::probe("NOT MEASURED: which form a real Winny 2.x accepts; the artefact's key record writes length+2, so the defect is in the top-level field alone")),

        Claim::new(
            "winny.filename_cipher_is_rc4",
            "the class named CRC4 is plain RC4 — identity permutation, Fisher-Yates shuffle over repeating key material, then the usual PRGA — and it enciphers a filename under a one-byte key taken from the low byte of the plaintext's byte sum",
            Tier::Derived,
        )
        .with(Evidence::probe("71/CRC4.cpp `setupkey`/`mf_CRC4_0000`/`crypter`; the known answer for key `Key` and text `Plaintext` is `bbf316e8d940af0ad3`, which a four-bit CRC cannot produce"))
        .with(Evidence::probe("71/CKey.cpp `mf_CKey_0280` — `local_03[0] = sum & 255; local_03[1] = 0; g_CRC4.setupkey(local_03); g_CRC4.crypter(...)`"))
        .with(Evidence::probe("tests/filename.rs::the_cipher_is_rc4_not_a_four_bit_crc plus six fixed vectors from scratch/winny_filename.py, a second implementation of both functions"))
        .with(Evidence::probe("NOT MEASURED: no Winny node contacted; the artefact is a reimplementation its own readme calls approximate")),

        Claim::new(
            "winny.filename_field_framing",
            "a filename field is either [sum: u16 LE][rc4(name)][00] or, bare, [rc4(name)][00]; the prefix is the only self-description and the bare form cannot be decoded because its key is the plaintext sum it does not carry",
            Tier::Derived,
        )
        .with(Evidence::probe("71/CKey.cpp mf_CKey_0280 — `arg_1` true copies `local_02` for `len+3` bytes, false copies `local_02+2` for `len+1`"))
        .with(Evidence::probe("tests/filename.rs::an_encoded_name_is_two_checksum_bytes_a_ciphertext_and_a_nul, ::the_bare_form_is_the_ciphertext_and_a_nul, ::a_field_shorter_than_its_prefix_and_nul_is_refused"))
        .with(Evidence::probe("mutants catching the missing NUL, a big-endian checksum, and a bare form that carries the checksum")),

        Claim::new(
            "winny.filename_zero_sum_and_corruption_marker",
            "a name whose byte sum is zero encodes with a zero prefix, which the artefact's own decoder reads as plaintext and enciphers again, so such a name cannot round-trip; a name that fails its 16-bit check decodes to a single '@'",
            Tier::Derived,
        )
        .with(Evidence::probe("71/CKey.cpp mf_CKey_0280 — branch A fires on `local_02[0]==0 && local_02[1]==0` and enciphers; the failure arm sets `local_02[0]='@', local_02[2]='@'`"))
        .with(Evidence::probe("tests/filename.rs::a_name_whose_sum_is_zero_cannot_round_trip_and_the_artefact_agrees, ::one_changed_ciphertext_byte_yields_the_corruption_marker, ::the_checksum_is_compared_as_sixteen_bits_not_as_its_low_byte"))
        .with(Evidence::probe("the low-byte-only comparison mutant first survived; a crafted field whose sum shares the stored low byte but not its high byte now covers it")),

        Claim::new(
            "winny.hash_text_and_reference",
            "a key hash renders as thirty-two lowercase hex characters, and a key reference is '%' followed by exactly those thirty-two, for thirty-three bytes in all",
            Tier::Derived,
        )
        .with(Evidence::probe("71/util.cpp:196 `ny_binhash2aschash` — `sprintf(local_00, \"%02x\", src[i])` then `strcat`"))
        .with(Evidence::probe("71/CKey.cpp:214 `mf_CKey_0040` — `if (! ((int)*arg_0!='%' || local_00!=33))` then `ny_aschash2binhash(arg_0+1, local_05)` and a sixteen-byte compare"))
        .with(Evidence::probe("scratch/hashref_check.c compiles the artefact's own two functions verbatim: text `00010f107f80abcddeadbeef12345678`, reference length 33, round-trip exact"))
        .with(Evidence::probe("tests/hashref.rs, 6 tests; 10 mutants 10 caught 0 survived"))
        .with(Evidence::probe("DIVERGENCE: `ny_aschash2binhash` is `sscanf(\"%2x\")` with `break` on failure, so a malformed string leaves the tail of the destination at whatever the caller held — the compiled check shows `00010f10` then twelve bytes of 0xAA. This crate refuses malformed text instead of returning a half-stale hash")),

        Claim::new(
            "winny.query_bucket",
            "a search string's sixteen-bit bucket is the first two bytes of its hash when it begins with '%', and otherwise the first usable byte pair, folded and packed high byte first",
            Tier::Derived,
        )
        .with(Evidence::probe("71/CMainControl.cpp:3423 `mf_CMainControl_0590`, which is what `m_KeySearchTable_.insert(make_pair(local_03, hashes))` keys on"))
        .with(Evidence::probe("scratch/bucket_check.c compiles that function and `ny_iskanji` verbatim; over every one- and two-byte input plus non-ASCII cases, 65,545 of 65,545 non-'%' inputs agree with the crate byte for byte"))
        .with(Evidence::probe("NOT COMPARED: the 257 '%' inputs whose reference is shorter than a valid hash. The C reads an uninitialised stack buffer and its answer changed between runs (44ca, then 6a99 for a bare '%'); the crate returns 0")),

        Claim::new(
            "winny.query_bucket_dead_skip_branch",
            "the pair 0x81 0x40 is not skipped although the source appears to skip it: the comparison is on a signed char, so the guard is always true for any byte above 0x7F, and the compiled function returns 0x8140",
            Tier::Derived,
        )
        .with(Evidence::probe("71/CMainControl.cpp:3436 — `(short)((int)*(arg_0+local_00))!=129` on a `char`, which is signed by default here"))
        .with(Evidence::probe("scratch/bucket_check.c, the compiled reference: `81 40` -> `8140`, `81 40 61 62` -> `8140`"))
        .with(Evidence::probe("tests/bucket.rs::the_ideographic_space_skip_never_fires_and_the_pair_is_returned — I had the skip implemented when I read it, and the compiler disagreed"))
        .with(Evidence::probe("NOT MEASURED: what a Winny 2.x actually returns; the recorded intent of the source is unobservable, so the compiled behaviour is what the crate reproduces")),

        Claim::new(
            "winny.cache_block_layout",
            "a key cache block is a 64-byte header (16 filler, 4 digest-or-counter, three words, a 16-byte hash, 11 bytes, a reserved byte, two length bytes, two flags), then the name as 256 bytes or as 241 + 11 + a word + 256, then one availability byte per block",
            Tier::Derived,
        )
        .with(Evidence::probe("71/CKey.cpp:651 `mf_CKey_0110`, whose `memcpy`/`*((int *))` offsets are the layout, and `mf_CKey_0190` for the availability bytes"))
        .with(Evidence::probe("scratch/winny_cacheblock.py, a transcription of the writer, produces byte-identical blocks in both name forms — 323 and 578 bytes — including the staged cipher"))
        .with(Evidence::probe("tests/cacheblock.rs, 6 tests; 11 mutants 11 caught 0 survived"))
        .with(Evidence::probe("the first fixture had `len_b60 == len_b62` and never read byte 59, so two mutants survived; a fixture with 9 and 200 at those offsets and an assertion on 59 closes them")),

        Claim::new(
            "winny.cache_block_duplicate_length_byte",
            "bytes 60 and 62 of a cache block are both set from `m_int_lenOriginalFilename_`, so one of the two offsets is dead weight",
            Tier::Derived,
        )
        .with(Evidence::probe("71/CKey.cpp mf_CKey_0110 — `gbuf[62]=*((char *)(&m_int_lenOriginalFilename_))` alongside the value `mf_CKey_0020` places at 60"))
        .with(Evidence::probe("tests/cacheblock.rs::offset_fifty_nine_is_reserved_and_the_two_length_bytes_can_disagree lets them differ, so a writer that wrote one and not the other would not be hidden"))
        .with(Evidence::probe("NOT MEASURED: which offset a reader trusts; no such reader exists in the artefact's trunk")),

        Claim::new(
            "winny.cache_block_staged_cipher",
            "the cache block's cipher runs in three stages — four bytes at 16 under \"header\", exactly 44 bytes at 20 under \"adsfu6\", then everything from 64 under the twelve *plaintext* bytes at 20 — so the last stage's key does not exist until the first two have run",
            Tier::Derived,
        )
        .with(Evidence::probe("71/CKey.cpp mf_CKey_0110, the `m_int_unk203 == 6` branch: `memcpy(local_05, gbuf+20, 12)` before `crypter(gbuf+16,4)`, then `crypter(gbuf+20,44)`, then `crypter(gbuf+64, len-64)` under `local_05`"))
        .with(Evidence::probe("scratch/winny_cacheblock.py reproduces both blocks byte for byte with the same three stages"))
        .with(Evidence::probe("tests/cacheblock.rs::the_last_cipher_stage_is_keyed_by_twelve_plaintext_bytes round-trips in the reverse order; mutants that widen stage two past 64 or narrow it to 32 are both caught")),

        Claim::new(
            "winny.key_announce_layout",
            "tag 11 is 33 bytes: the tag, three words packed at offsets 1, 5 and 9, a 16-byte hash at 13, and a word at 29 — both ends are in the trunk, so the offsets are evidence rather than inference",
            Tier::Derived,
        )
        .with(Evidence::probe("71/CMainControl.cpp:5255 `mf_CMainControl_0890` writes it; `:5279` `mf_CMainControl_0900` reads it as `*(int*)(d)`, `*(int*)(d+4)`, `*(int*)(d+8)`, `d+12`, `*((unsigned int*)(d+28))`"))
        .with(Evidence::probe("scratch/keyannounce_check.c compiles the writer verbatim: 33 bytes `0b7856341200000000200000005a5a…04000100`, byte-identical to the crate's"))
        .with(Evidence::probe("tests/keyannounce.rs, 5 tests; 9 mutants 9 caught 0 survived"))
        .with(Evidence::probe("the first run's \"tag is twelve\" mutant survived because the test compared against the constant itself; a literal assertion now pins it")),

        Claim::new(
            "winny.key_announce_guard_shortfall",
            "the receive dispatcher guards tag 11 at 32 bytes counting the tag, while the writer emits 33 — so the guard admits a 31-byte body whose last word at body offset 28 is one byte short",
            Tier::Derived,
        )
        .with(Evidence::probe("71/CMainControl.cpp:4192 — `if (! (local_04!=11||local_03<32) )`; `:5266` — `mf_CMainControl_0370(local_05, local_25, 33)`"))
        .with(Evidence::probe("`local_03` includes the tag: `mf_CMainControl_0370` (`:1391`) writes its `len` argument as the frame length and copies that many bytes from the buffer whose byte 0 is the tag, and tag 10's guard is `local_03 != 1` for a message with no body"))
        .with(Evidence::probe("tests/keyannounce.rs::the_guard_approves_thirty_two_bytes_for_a_thirty_three_byte_message — the crate requires 33 and refuses 32"))
        .with(Evidence::probe("NOT MEASURED: whether a Winny 2.x sender pads to 36 or the guard's 32 is simply wrong; no node was contacted")),

        Claim::new(
            "winny.rendezvous_pair",
            "tags 22 and 23 are one nine-byte message — the tag, four plain address octets, a four-byte port — sent in both directions, and the dispatcher guards both at 8 because its length counts the tag",
            Tier::Derived,
        )
        .with(Evidence::probe("71/CMainControl.cpp:4962 — the grant branch writes `local_16[0]=22`, the four `m_ipaddr3` octets, `*((int *)(local_13+4))=m_hostArray[arg_2].m_port1`, then `mf_CMainControl_0370(...,9)`; tag 23 the same with `local_11`"))
        .with(Evidence::probe("71/CMainControl.cpp:4233 and :4244 — both guards are `local_03<8` and both read `*((int *)(local_24+4))` as the port"))
        .with(Evidence::probe("scratch/rendezvous_check.c compiles both writers verbatim: `grant=16cb007107401f0000 req=17cb007107401f0000`, byte-identical to the crate's, `body_only_equal=1`"))
        .with(Evidence::probe("tests/rendezvous.rs, 6 tests; 8 mutants 8 caught 0 survived"))
        .with(Evidence::probe("NOT MEASURED: whether a live peer accepts these as the first message on a link; no node was contacted")),

        Claim::new(
            "winny.rendezvous_address_unmasked",
            "the rendezvous address travels in the clear even though eleven other sites in the same file call `ny_addrcrypter` for theirs",
            Tier::Derived,
        )
        .with(Evidence::probe("71/CMainControl.cpp:4962-4972 — the writer copies `m_ipaddr3`'s octets one at a time and calls no cipher"))
        .with(Evidence::probe("tests/rendezvous.rs::the_address_is_not_masked_where_eleven_other_sites_mask_theirs compares the wire against the masked sequence `[203,94,47,89]` and asserts they differ"))
        .with(Evidence::probe("a round trip cannot see this: only the comparison against the masked sequence can, which is why the test builds that sequence")),

        Claim::new(
            "winny.hash_verdict_trio",
            "tags 24, 26 and 27 share one twenty-byte body — a 16-byte hash and a word — and tag 24 guards 17 bytes while reading a word at body offset 16, three bytes past what it admitted",
            Tier::Derived,
        )
        .with(Evidence::probe("71/CMainControl.cpp:4257 — `if (! (local_04!=24||local_03<17) )` then `memcpy(local_29,local_28,16)` and `*((int *)(local_29+16))=...`; `:4285` and `:4294` guard 26 and 27 at 20"))
        .with(Evidence::probe(":10468 — `mf_CMainControl_1490` writes tag 26 as `local_06[0]=26`, `memcpy(local_01,arg_3,16)`, `*((int *)(local_01+16))=...`, `mf_CMainControl_0370(...,21)`"))
        .with(Evidence::probe("scratch/hashverdict_check.c compiles the tag-24 branch verbatim: `1b3c…3c01000000`, 21 bytes, byte-identical to the crate's; a failed lookup gives `00000000`"))
        .with(Evidence::probe("tests/hashverdict.rs, 7 tests; 8 mutants 8 caught 0 survived — the first run's \"folded to a bool\" survived until a non-boolean word was encoded rather than only parsed"))
        .with(Evidence::probe("NOT MEASURED: the lookup that decides the answer; `mf_CMainControl_1520` reads the key buffer, which no capture here exercises")),

        Claim::new(
            "winny.query_broadcast_sixteen_byte_second_name",
            "tags 12 and 15 carry two names and a word in 277 bytes, and the second name's field is only sixteen bytes: the writer strides by 256 for `strcpy` but puts the word at body 272, so a longer second name has its seventeenth byte onwards written over by the word",
            Tier::Derived,
        )
        .with(Evidence::probe("71/CMainControl.cpp:4796 — `local_02[0]=12`, `strcpy(local_00,arg_0)`, `strcpy(local_00+256,arg_1)`, `*((int *)(local_00+272))=m_int_unk41`, `mf_CMainControl_0370(local_01,local_02,277)`"))
        .with(Evidence::probe("71/CMainControl.cpp:4198 and :4204 — both branches read `local_21+256` for the second name and `*((int *)(local_21+272))` for the word, and **neither has an `local_03` guard**: the only two bodies in the dispatcher without one"))
        .with(Evidence::probe("scratch/querybroadcast_check.c compiles the writer verbatim: every one of the 18 bytes it actually writes matches the crate; the 259 differing bytes are all `0xEE`, the artefact's uninitialised buffer between the names — which the artefact therefore **transmits**, and the crate zeroes"))
        .with(Evidence::probe("tests/querybroadcast.rs, 6 tests; 9 mutants 9 caught 0 survived"))
        .with(Evidence::probe("NOT MEASURED: whether a live peer's second name is ever longer than fifteen bytes; the six-byte name in the transcription is the only one here")),

        Claim::new(
            "winny.text_body_has_no_terminator",
            "tag 17 carries the tag and the text and **no NUL**: the writer passes `strlen(arg_0)+1` to `mf_CMainControl_0370`, which copies that many bytes from the tag, leaving the `strcpy`'s terminator behind",
            Tier::Derived,
        )
        .with(Evidence::probe("71/CMainControl.cpp:9885 — `local_02[0]=17`, `strcpy(local_00,arg_0)`, `mf_CMainControl_0370(local_01,local_02,strlen(arg_0)+1)`; `:1391` — `0370` copies `len` bytes from the buffer whose byte 0 is the tag"))
        .with(Evidence::probe("scratch/text_check.c compiles the writer verbatim: `len=6 hex=1168656c6c6f` for \"hello\" — six bytes, last byte `0x6f`, no terminator; byte-identical to the crate's"))
        .with(Evidence::probe("tests/text.rs, 7 tests; 8 mutants 8 caught 0 survived. My first version of the crate sent a terminator and the C cross-check refused it — the reference is the oracle, not my reading of `strcpy`")),

        Claim::new(
            "winny.text_receive_terminator_past_the_guard",
            "the tag-17 receiver `memcpy`s the body down over the tag and writes its terminator at `gbuf+local_03`, the first index the `local_03 < 128` guard does not cover",
            Tier::Derived,
        )
        .with(Evidence::probe("71/CMainControl.cpp:4219 — `memcpy(gbuf_recvbuf,tmp,local_03)`, `*(gbuf_recvbuf+local_03)=0`, then `mf_CMainControl_1390(arg_0,gbuf_recvbuf)`"))
        .with(Evidence::probe("scratch/text_check.c reproduces it: after a 128-byte body the terminator lands at index 128 (`at128=00`) and index 129 is untouched (`at129=ee`)"))
        .with(Evidence::probe("the `memcpy` overlaps its source; a forward copy from an equal address happens to work, which is recorded rather than claimed safe")),

        Claim::new(
            "winny.handshake_hello_rc4",
            "tag 0's twenty-byte body is RC4 under the key `98789asj` — version 12710 little-endian then an eighteen-byte `sprintf` banner — and it is the only encrypted body found so far",
            Tier::Derived,
        )
        .with(Evidence::probe("71/CMainControl.cpp:3712-3731 — `local_12[0]=0`, `*((int *)local_02)=12710`, `sprintf(local_02+4,\"Winny Ver2.0b1    \")`, `local_00.setupkey(\"98789asj\")`, `local_00.crypter(local_12+1,20)`, `mf_CMainControl_0370(arg_0,local_12,21)`"))
        .with(Evidence::probe("71/CMainControl.cpp:4047 — the receiver `setupkey(\"98789asj\")` and `crypter(gbuf_recvbuf+1,20)` on the same twenty bytes, then `memcmp(local_05+4,\"Winny Ver2.0\",12)`"))
        .with(Evidence::probe("scratch/handshake_check.c compiles both directions: ciphertext `005f9c51446217f43658711c5eb7332084e7bb9b5d`, and a fresh RC4 instance decrypts it to version 12710 and banner `Winny Ver2.0b1  `. Byte-identical to the crate's"))
        .with(Evidence::probe("tests/handshake.rs, 8 tests; 10 mutants 10 caught 0 survived"))
        .with(Evidence::probe("NOT MEASURED: no live Winny node was contacted, so whether 12710 is accepted in practice is unknown; the crate only reproduces the receiver's own range check")),

        Claim::new(
            "winny.handshake_banner_overflows_two_bytes",
            "the writer `sprintf`s an eighteen-byte banner into sixteen bytes at the end of the message, so its last two bytes land past what `mf_CMainControl_0370` sends; the field carries `\"Winny Ver2.0b1  \"` and the message no more",
            Tier::Derived,
        )
        .with(Evidence::probe("71/CMainControl.cpp:3721 — `sprintf(local_02+4,\"Winny Ver2.0b1    \")` is eighteen bytes into the sixteen that remain of `local_12[0..21]`; `:3728` sends 21 bytes"))
        .with(Evidence::probe("tests/handshake.rs::the_hello_round_trips_to_the_version_and_banner_the_writer_intended asserts `BANNER_STR - HELLO_STR == 2` and the field equals the first sixteen bytes"))
        .with(Evidence::probe("the receiver compares only twelve (`memcmp(...,12)`), so the two lost bytes were never checked either")),

        Claim::new(
            "winny.self_introduction_layout",
            "tag 3 carries the sender's address and port, a DDNS name whose length is the low byte of an `int`, and three cluster words each capped at a hundred bytes — and the dispatcher's guard admits a body two bytes shorter than the fixed prefix it reads",
            Tier::Derived,
        )
        .with(Evidence::probe("71/CMainControl.cpp:3738-3776 — the writer's offsets: port at body 4, `*(local_06+8)` the name length, name at body 12, `local_06[i+9]` the three cluster lengths, `if (local_09>100) local_09=100`"))
        .with(Evidence::probe("71/CMainControl.cpp:4129 — the receiver reads `*((int *)(local_10+4))`, `*(local_10+8)`, `memcpy(local_33,local_10+12,...)` and loops `*((local_10+9)+i)`, under `local_03 < 12`"))
        .with(Evidence::probe("scratch/selfintro_check.c compiles the writer verbatim: 37 bytes, byte-identical to the crate's; a 256-byte name writes `length_byte=0` with a 276-byte body, which the receiver would then read as a zero-length name followed by the name's own bytes as cluster words"))
        .with(Evidence::probe("tests/selfintroduction.rs, 7 tests; 10 mutants 10 caught 0 survived"))
        .with(Evidence::probe("NOT MEASURED: whether a live peer ever sends a name over 255 bytes; the wrap is derived from the writer's own arithmetic")),

        Claim::new(
            "winny.referral_unaligned_linespeed",
            "tag 4's linespeed sits at body **13**, immediately after a one-byte flag at 12 — unaligned, so a decoder reading a word at 16 would take the flag's neighbour and three cluster-length bytes instead",
            Tier::Derived,
        )
        .with(Evidence::probe("71/CMainControl.cpp:6130-6151 — `local_07[12]=(unsigned char)(...BBSNode...)` then `*((int *)(local_07+13))=local_05->m_int_lineSpeed`; `:4141` reads `SetLineSpeed(*((int *)(arg_0+13)))`"))
        .with(Evidence::probe("scratch/referral_check.c compiles the writer verbatim: 31 bytes byte-identical to the crate's, and prints `word_at_13=384000 word_at_16=83887360` — the two readings of the same bytes"))
        .with(Evidence::probe("tests/referral.rs::the_linespeed_sits_at_body_thirteen_behind_a_single_flag_byte asserts what a decoder reading 16 would get"))
        .with(Evidence::probe("the guard is `local_03 < 20` while the fixed prefix is twenty bytes of body: `local_03` counting the tag leaves nineteen, one short of the writer's own `local_08 = 20`"))
        .with(Evidence::probe("tests/referral.rs, 8 tests; 10 mutants 10 caught 0 survived — \"the flag is read as a word\" survived until a linespeed with a non-zero low byte was used"))
        .with(Evidence::probe("NOT MEASURED: whether a live peer sends thirty referrals or fewer; the cap is the writer's own `if (local_02>30) break`")),

        Claim::new(
            "winny.bbs_port_announcement",
            "tag 5 is five bytes — the tag and a four-byte BBS port — and is what promotes a link to a BBS node at the receiver; its guard admits three bytes of body for a four-byte read, and nothing bounds the port",
            Tier::Derived,
        )
        .with(Evidence::probe("71/CMainControl.cpp:3705 — `gbuf_recvbuf[0]=5`, `*((int *)local_07)=m_port_bbsaccept_`, `mf_CMainControl_0370(arg_0,gbuf_recvbuf,5)`"))
        .with(Evidence::probe("71/CMainControl.cpp:4137 — `local_03 < 4`, `SetBbsPort(*((int *)local_18))`, then `m_hostArray[local_19].m_flgIsBBSNode_8 = true`"))
        .with(Evidence::probe("scratch/bbsport_check.c compiles the writer verbatim: `len=5 hex=05401f0000`, byte-identical to the crate's"))
        .with(Evidence::probe("tests/bbsport.rs, 4 tests; 7 mutants 7 caught 0 survived"))
        .with(Evidence::probe("NOT MEASURED: the BBS port's real range on a live network; the crate carries any word because the reader does")),

        Claim::new(
            "winny.local_03_counts_the_tag",
            "`local_03` in the receive dispatcher is the whole message's length including the tag byte, proved by tag 16's `local_03 != 1` guard against a writer that sends exactly one byte — every `local_03 < N` guard elsewhere in this crate therefore admits a body of N-1",
            Tier::Derived,
        )
        .with(Evidence::probe("71/CMainControl.cpp:4755 — `local_01=16; mf_CMainControl_0370(local_00,&local_01,1);` sends one byte"))
        .with(Evidence::probe("71/CMainControl.cpp:4186 — `if (! (local_04!=16||local_03!=1) )` is an equality on 1; a body-length reading could never satisfy it, so the branch would be dead"))
        .with(Evidence::probe("71/CMainControl.cpp:4045 — `local_03=mf_CHost_0150(gbuf_recvbuf,...)` returns the frame's length prefix, and `:1391` `mf_CMainControl_0370` writes its `len` argument as that prefix"))
        .with(Evidence::probe("this resolves the arithmetic behind tags 11 (32 vs a 33-byte message), 24 (17 vs 21), 5 (4 vs 5) and 4 (20 vs the 20-byte fixed prefix): each guard is one short of the body it permits a read from"))
        .with(Evidence::probe("a `<` guard cannot distinguish the two readings; this equality is the only branch in the dispatcher that can, which is why it is the proof rather than a corroboration")),

        Claim::new(
            "winny.tag_31_has_no_reader",
            "tag 31 is written after a run of referrals and `local_04 == 31` appears nowhere in `CMainControl.cpp`: the artefact sends a message its own dispatcher does not handle",
            Tier::Derived,
        )
        .with(Evidence::probe("71/CMainControl.cpp:6160 — `local_12[0]=31; mf_CMainControl_0370(local_01,local_12,1);`"))
        .with(Evidence::probe("`grep -nE 'local_04(!=|==)31' CMainControl.cpp` returns nothing; the only occurrence of 31 as a tag is that writer"))
        .with(Evidence::probe("tests/control.rs::tag_thirty_one_is_the_end_of_the_referral_run_and_has_no_reader asserts `reader() == None` and `parse(&[31])` is `NoReader`"))
        .with(Evidence::probe("ABSENT, not guessed: no handler was invented for it; the crate encodes it and refuses to parse it")),

        Claim::new(
            "winny.upload_block",
            "tag 21 is a data block: `[work u32][block u32][md5 16][payload]`, a payload of n bytes being n+25 on the wire — two words, a digest and the payload after the tag. The digest covers the **plaintext** and the wire carries RC4 ciphertext under a key derived from the block index; the receiver's cache stores the tail verbatim, so an entry is `[digest 16][ciphertext]` at `block*0x10010+320`",
            Tier::Derived,
        )
        .with(Evidence::probe("71/CMainControl.cpp:5394 — `gbuf[0]=21`, work at body 0, block at body 4, `fread(local_12+24,1,0x10000)`, `MD5calc(local_12+24,local_12+8,local_13)` **then** `m_CRC4.crypter(local_12+24,local_13)`, `local_10=local_13+16`, `mf_CMainControl_0370(...,local_10+9)`"))
        .with(Evidence::probe("71/CMainControl.cpp:4227 — the guard is `local_03<9` and the handler gets `local_23+8` with length `local_03-9`"))
        .with(Evidence::probe("71/CMainControl.cpp:5547 — the receiver reverses the order: `memcpy(gbuf,arg_3,arg_4)`, `crypter(gbuf+16,arg_4-16)`, `MD5calc(&gbuf[16],gbuf,arg_4-16)`, `memcmp(arg_3,gbuf,16)`, then `fwrite(arg_3,arg_4,1,...)` — the ciphertext and digest stored verbatim"))
        .with(Evidence::probe("71/CMainControl.cpp:5418 — the cache path `fseek(...,mf_CKey_0170()+(local_11*0x10010+320))` and `fread(local_12+8,1,0x10010)`: the on-disk stride agrees with the store, 0x10010 = 0x10000 + 16"))
        .with(Evidence::probe("scratch/uploadblock_check.c compiles the writer's layout verbatim: `wire=65 body=64` and a 64-byte hex string identical to the crate's, with the digest at body 8 and the payload at body 24"))
        .with(Evidence::probe("tests/uploadblock.rs, 7 tests; 12 mutants 12 caught 0 survived"))
        .with(Evidence::probe("NOT MEASURED: the block-index → RC4 key derivation `mf_CKey_0200` (the function is declared in a class whose body this artefact does not carry), and any live block transfer")),

        Claim::new(
            "winny.upload_block_guard_underflow",
            "tag 21's guard (`local_03 < 9`) admits a message with no tail at all, and the handler then evaluates `arg_4 - 16` on that tail — a negative length passed to `m_CRC4.crypter` and `MD5calc` after a `memcpy` of `arg_4` bytes and a 16-byte `memcmp`. The writer's own gate (`local_10 > 16`) means no conforming writer sends one",
            Tier::Derived,
        )
        .with(Evidence::probe("71/CMainControl.cpp:4227 — `local_03 < 9`; the minimum admitted body is 8 bytes, tail 0"))
        .with(Evidence::probe("71/CMainControl.cpp:5547 — `m_CRC4.crypter(gbuf20000_hatena5+16,arg_4+-16)` and `MD5calc(&gbuf20000_hatena5[16],...,arg_4+-16)`: `arg_4+-16` is signed"))
        .with(Evidence::probe("71/CMainControl.cpp:5444 — `if (local_10>16)` is the writer's send gate, so conforming messages carry at least 17 tail bytes"))
        .with(Evidence::probe("uploadblock::cipher_len(0) == -16 and cipher_len(15) == -1 assert the handler's arithmetic; tests/uploadblock.rs refuses a 15-byte tail with ShortTail{need:16,got:15}"))
        .with(Evidence::probe("the crate reproduces the writer's gate (EmptyBlock on a zero-byte payload) and refuses what the dispatcher admits, rather than reproducing a negative length")),

        Claim::new(
            "winny.indirect_request",
            "tag 25 is `[masked addr 4][port u32][hash 16][name]` — 24 fixed bytes and a name — and it **masks** its address with `ny_addrcrypter` where tags 22/23 in the same file do not. The name is sent **without a terminator**: `strcpy` wrote one, but the length is `strlen+25`, one short of including it, so the receiver's `strcpy` reads past the message",
            Tier::Derived,
        )
        .with(Evidence::probe("71/CMainControl.cpp:9766 — `gbuf[0]=25`, port at body 4, `ny_addrcrypter(&local_01,arg_0->m_ipaddr_1__)` then `memcpy(local_00,&local_01,4)`, hash at body 8, `strcpy(local_00+24,arg_1)`, send `strlen(arg_1)+25`"))
        .with(Evidence::probe("71/CMainControl.cpp:4270 — guard `local_03<25`, handler `mf_CMainControl_1490(arg_0, *(int*)(local_30+4), local_30, local_30+8, local_30+24)` — the same handler tag 24 reaches with a bare hash"))
        .with(Evidence::probe("scratch/indirectrequest_check.c compiles the writer verbatim: `len=33` and hex `19c0f65f57901f000033…736f6e672e6d7033` identical to the crate's, and its own note records the NUL at index 33, one past the sent length"))
        .with(Evidence::probe("tests/indirectrequest.rs, 7 tests; 12 mutants 12 caught 0 survived"))
        .with(Evidence::probe("the round trip is deliberately **not** an identity on the address: `parse(encode(x)).address == masked_addr(x.address)`, because a crate that skipped the mask at both ends would pass an equality test and never interoperate")),

        Claim::new(
            "winny.solicit_query_split_by_one_gate",
            "tags 10 and 16 are the same one-byte request dispatching to `mf_CMainControl_0850` and `0860`, two functions identical but for `0860` requiring `m_flg_IsJoiningBBSCluster_` and passing `true` where `0850` passes `false`",
            Tier::Derived,
        )
        .with(Evidence::probe("71/CMainControl.cpp:4178 — tag 10's guard is `local_03!=1`, handler `0850`"))
        .with(Evidence::probe("71/CMainControl.cpp:4186 — tag 16's guard is `local_03!=1`, handler `0860`"))
        .with(Evidence::probe("71/CMainControl.cpp:4770 and :4783 — the two handler bodies differ only in the `m_flg_IsJoiningBBSCluster_` test and the final `false`/`true` argument to `1110`/`1120`"))
        .with(Evidence::probe("tests/control.rs asserts `bbs_flag()` and `requires_bbs_cluster()` agree for both, which is what makes them one feature split by a gate rather than two")),

        Claim::new(
            "winny.dispatcher_tag_table",
            "the receive dispatcher handles exactly twenty tags — 0,1,2,3,4,5,10,11,12,13,15,16,17,21,22,23,24,25,26,27 — and seventeen of them are written somewhere in the same file; tag 10 and 16 are read-only in this artefact and tag 31 is written with no reader. Every one now has a body in this crate",
            Tier::Derived,
        )
        .with(Evidence::probe("`grep -oE 'local_04(!=|==)(0x[0-9a-f]+|[0-9]+)' CMainControl.cpp | sort -u` -> the twenty read tags, once `38` is discarded as the `'&'` byte in a string scan at `:10197`"))
        .with(Evidence::probe("`grep -oE '[0]=[0-9]+;' CMainControl.cpp | sort -n -u` -> 0,1,2,3,4,5,11,12,17,21,22,23,24,25,26,27,31"))
        .with(Evidence::probe("an earlier pass counted 38 as a tag; `grep -n 'local_04!=38'` finds only `*local_04==38` at `:10197`, a character comparison inside a string scan — corrected here rather than carried forward")),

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
    assert_eq!(unverified, vec!["winny.what_is_not_here"]);
}