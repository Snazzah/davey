//! Ported from libdave
//! [`cpp/test/byte_order_tests.cpp`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/byte_order_tests.cpp)
//!
//! libdave tests its byte order helpers directly. This crate uses `to_le_bytes` and `to_be_bytes`
//! in place, so these tests check the bytes that end up in a frame and in the MLS objects.

use openmls::prelude::*;

use crate::{
  DaveSession,
  cryptor::{
    AES_GCM_128_NONCE_BYTES, Codec, MARKER_BYTES, MediaType, aead_cipher::AeadCipher,
    encryptor::Encryptor, frame_processors::InboundFrameProcessor,
  },
};

use super::{
  common::{RANDOM_BYTES, from_hex, static_key_ratchet},
  session::TEST_PROTOCOL_VERSION,
};

/// libdave: [`DaveTests.ExpandTruncatedNonceIsLittleEndian`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/byte_order_tests.cpp#L16)
#[test]
fn expand_truncated_nonce_is_little_endian() {
  const USER_ID: &str = "0123456789876543210";
  let frame = from_hex(RANDOM_BYTES);

  let mut encryptor = Encryptor::new();
  encryptor.set_key_ratchet(static_key_ratchet(USER_ID));
  let mut encrypted_frame = vec![0u8; frame.len() * 2];
  let mut bytes_written = 0;
  // encrypt until the truncated nonce spans two bytes, so that its byte order shows
  for _ in 0..0x0102 {
    bytes_written = encryptor
      .encrypt(&MediaType::AUDIO, Codec::OPUS, &frame, &mut encrypted_frame)
      .unwrap();
  }

  let mut frame_processor = InboundFrameProcessor::new();
  frame_processor.parse_frame(&encrypted_frame[..bytes_written]);
  assert!(frame_processor.encrypted);
  assert_eq!(frame_processor.truncated_nonce, 0x0102);

  let expected_nonce: [u8; AES_GCM_128_NONCE_BYTES] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x01, 0x00, 0x00,
  ];
  let mut ratchet = static_key_ratchet(USER_ID);
  let (key, _) = ratchet.get(0).unwrap();
  let mut plaintext = frame_processor.ciphertext.clone();
  AeadCipher::new(key)
    .unwrap()
    .decrypt(
      &mut plaintext,
      &expected_nonce,
      &frame_processor.authenticated,
      &frame_processor.tag,
    )
    .expect("the frame should decrypt with the little-endian nonce");
  assert_eq!(plaintext, frame);
}

/// libdave: [`DaveTests.BigEndianBytesRoundTrip`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/byte_order_tests.cpp#L29)
#[test]
fn big_endian_bytes_round_trip() {
  const USER_ID: u64 = 0x0102030405060708;
  const GROUP_ID: u64 = 0x1112131415161718;
  const EXPECTED_USER_ID: [u8; 8] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];

  let mut session = DaveSession::new(TEST_PROTOCOL_VERSION, USER_ID, GROUP_ID, None).unwrap();
  assert_eq!(session.user_id(), USER_ID);
  assert_eq!(session.channel_id(), GROUP_ID);

  let key_package = session.create_key_package().unwrap();
  let key_package = KeyPackageIn::tls_deserialize_exact_bytes(&key_package).unwrap();
  assert_eq!(
    key_package
      .unverified_credential()
      .credential
      .serialized_content(),
    EXPECTED_USER_ID
  );
}

/// libdave: [`DaveTests.MarkerBytes`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/byte_order_tests.cpp#L36)
#[test]
fn marker_bytes() {
  assert_eq!(MARKER_BYTES, [0xFA, 0xFA]);
}
