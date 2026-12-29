//! Ported from libdave
//! [`cpp/test/corpus_regression_tests.cpp`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/corpus_regression_tests.cpp)
//!
//! The seeds in `tests/corpus` are copied from libdave's
//! [`cpp/afl-driver/input`](https://github.com/discord/libdave/tree/b5463c443df74db75a713c775b09a847621e6d62/cpp/afl-driver/input).
//! They are excluded from the published crate, where this test skips itself.

use std::{fs, path::Path};

use crate::cryptor::{MediaType, decryptor::Decryptor};

use super::common::static_key_ratchet;

/// libdave: `LLVMFuzzerTestOneInput` in
/// [`cpp/afl-driver/src/main.cpp`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/afl-driver/src/main.cpp)
fn fuzz_one_input(data: &[u8]) {
  // FuzzedDataProvider takes the media type from the end of the input, which leaves 2 as a media
  // type that is neither audio nor video. libdave fails such a frame before parsing it
  let (frame, media_type) = match data.split_last() {
    Some((selector, frame)) => (frame, selector % 3),
    None => (data, 0),
  };
  let media_types: &[MediaType] = match media_type {
    0 => &[MediaType::AUDIO],
    1 => &[MediaType::VIDEO],
    _ => &[],
  };

  for &media_type in media_types {
    // libdave only replays against a decryptor without a key ratchet. The other two reach the
    // passthrough copy and the decryption of a parsed frame
    let mut without_ratchet = Decryptor::new();
    let mut passthrough = Decryptor::new();
    passthrough.transition_to_passthrough_mode(true, 0);
    let mut with_ratchet = Decryptor::new();
    with_ratchet.transition_to_key_ratchet(static_key_ratchet("0123456789876543210"));

    for decryptor in [&mut without_ratchet, &mut passthrough, &mut with_ratchet] {
      let mut out_frame =
        vec![0u8; Decryptor::get_max_plaintext_byte_size(media_type, frame.len())];
      let _ = decryptor.decrypt(media_type, frame, &mut out_frame);
    }
  }
}

/// Replays every seed in the fuzz corpus through the fuzz entry point. This catches regressions on
/// inputs that previously exercised parsing edge cases.
///
/// libdave: [`CorpusRegressionTests.ReplaysFuzzCorpus`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/corpus_regression_tests.cpp#L23)
#[test]
fn replays_fuzz_corpus() {
  // the seeds are left out of the published crate
  let corpus_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus");
  if !corpus_dir.is_dir() {
    eprintln!("skipping, no fuzz corpus at {}", corpus_dir.display());
    return;
  }

  let mut replayed = 0;
  for entry in fs::read_dir(corpus_dir).unwrap() {
    let path = entry.unwrap().path();
    if !path.is_file() {
      continue;
    }

    let bytes = fs::read(&path).unwrap();
    // the whole seed is replayed as a frame too, as the split above drops its last byte
    for data in [&bytes[..], &[&bytes[..], &[0][..]].concat()] {
      if let Err(panic) = std::panic::catch_unwind(|| fuzz_one_input(data)) {
        panic!("seed {} panicked: {panic:?}", path.display());
      }
    }
    replayed += 1;
  }

  assert!(replayed > 0);
}
