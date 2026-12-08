//! zlib streams produced by Python 3's zlib.compress(data, 9), so the decoder is
//! checked against an external implementation and not only against this crate's own
//! stored-block encoder.
//!
//! `btype` is the DEFLATE block type of the FIRST block: 2 means dynamic Huffman,
//! which this crate never writes but every real peer sends.

/// (name, compressed bytes as hex, first block type, uncompressed length)
pub const CASES: &[(&str, &str, u8, usize)] = &[
    ("empty",
     "78da030000000001",
     1, 0),
    ("one",
     "78da4b040000620062",
     1, 1),
    ("repeat",
     "78da4b4c4a4e1c45a368140d1c020070025898",
     1, 900),
    ("binary",
     concat!(
            "78da6360646266616563e7e0e4e2e6e1e5e3171014121611151397909492969195935750545256515553d7d0",
            "d4d2d6d1d5d33730343236313533b7b0b4b2b6b1b5b37770747276717573f7f0f4f2f6f1f5f30f080c0a0e09",
            "0d0b8f888c8a8e898d8b4f484c4a4e494d4bcfc8cccacec9cdcb2f282c2a2e292d2bafa8acaaaea9adab6f68",
            "6c6a6e696d6befe8eceaeee9edeb9f3071d2e42953a74d9f3173d6ec3973e7cd5fb070d1e2254b972d5fb172",
            "d5ea356bd7addfb071d3e62d5bb76ddfb173d7ee3d7bf7ed3f70f0d0e123478f1d3f71f2d4e93367cf9dbf70",
            "f1d2e52b57af5dbf71f3d6ed3b77efdd7ff0f0d1e3274f9f3d7ff1f2d5eb376fdfbdfff0f1d3e72f5fbf7dff",
            "f1f3d7ef3f7ffffd6718f5ffa8ff47fd3feaff51ff8ffa7fd4ff23ceff002b017bbd"),
     1, 2304),
    ("text9",
     concat!(
            "78daedcadb1182301440c1566e05f604181105a398f8a07a98d4b19f67ce966b8a579d867bf46bfe3ee2927f",
            "71abcbf31df993d628c79ebbed1fe73c9e5ac1300cc3300cc3300cc3300cc3300cc3300cc3300cc3300cc330",
            "0cc3300cc3300cc3300cc3300cc3300cc3300cc3300cc3300cc3300cc3300cc3300cc3300cc330dcf00e348e",
            "cc7e"),
     2, 22500),
    ("big",
     concat!(
            "78daedcf438210000000c0cdb6b9d9b66ddbb66dd766dbb66ddbb66d5ba7fed079e60713102672ac84c9d365",
            "cd53b854c51af59bb5edd27bd088f1d3e62e59bd69e781e3e7aede79fceae38f6061a3c44e94227db6bc454a",
            "57aad9a079bbae7d068f9c307dded2359b771d3c71fedadd27af3ffd0c1e2e6a9cc4293364cf57b44ce55a0d",
            "5bb4efd677c8a88933e62f5bbb65f7a19317aedf7bfae6f3af10e1a3c50d4c953147fe6265abd46ed4b243f7",
            "7e43474f9ab960f9baad7b0e9fba78e3feb3b75f7e878c103d5e92d4997216285eae6a9dc6ad3af6e83f6ccc",
            "e4590b57acdfb6f7c8e94b371f3c7ff7f54fa88831e2274d933957c112e5abd56dd2ba53cf014163a7cc5eb4",
            "72c3f67d47cf5cbef5f0c5fb6f7f43478a992059da2cb90b95ac50bd5ed3369d7b0d1c3e6eea9cc5ab36eed8",
            "7fecec95db8f5e7ef81ea0aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae",
            "aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae",
            "aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae",
            "aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae",
            "aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae",
            "aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae",
            "aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae",
            "aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae",
            "aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae",
            "aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae",
            "aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae",
            "aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae",
            "aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae",
            "aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae",
            "aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae",
            "aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae",
            "aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae",
            "aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaefebff57f73f58a86"),
     2, 200000),
];
