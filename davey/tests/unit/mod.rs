//! Unit tests ported from [libdave](https://github.com/discord/libdave)
//! pinned to libdave commit
//! [`8de72b1`](https://github.com/discord/libdave/tree/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169).
//! Tests that link to
//! [`b5463c4`](https://github.com/discord/libdave/tree/b5463c443df74db75a713c775b09a847621e6d62)
//! are ported from that commit.

mod common;

mod aead_cipher;
mod byte_order;
mod capi;
mod codec_utils;
mod corpus_regression;
mod cryptor;
mod cryptor_manager;
mod displayable_code;
mod fingerprint;
mod hash_ratchet;
mod key_pair;
mod session;
