//! Ported from libdave
//! [`cpp/test/capi/basic_tests.c`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/capi/basic_tests.c)
//!
//! libdave's C API hands out the session, encryptor and decryptor separately. Here the session
//! owns the encryptor and the decryptors, so the tests go through [`DaveSession`].

use std::collections::HashSet;

use crate::{
  DAVE_PROTOCOL_VERSION, DaveSession, MediaType, ProposalsOperationType,
  errors::{DecryptError, EncryptError, GetPairwiseFingerprintError},
};

use super::{
  common::{RANDOM_BYTES, from_hex},
  session::{TEST_GROUP_ID, TEST_PROTOCOL_VERSION, TestExternalSender, USER_A, USER_B},
};

/// libdave: [`TestMaxProtocolVersion`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/capi/basic_tests.c#L55)
#[test]
fn max_protocol_version() {
  assert_eq!(DAVE_PROTOCOL_VERSION, 1);
}

/// libdave's encryptor starts in passthrough mode and copies frames until it is given a key
/// ratchet. A session has no such mode for outgoing frames and refuses to encrypt instead.
///
/// libdave: [`TestEncryptorPassthrough`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/capi/basic_tests.c#L63)
#[test]
fn encrypt_without_key_ratchet_is_refused() {
  let mut session = DaveSession::new(TEST_PROTOCOL_VERSION, USER_A, TEST_GROUP_ID, None).unwrap();
  assert!(!session.can_encrypt());
  assert!(matches!(
    session.encrypt_opus(&from_hex(RANDOM_BYTES)),
    Err(EncryptError::NotReady)
  ));
}

/// libdave: [`TestSession`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/capi/basic_tests.c#L374)
#[test]
fn session() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = DaveSession::new(TEST_PROTOCOL_VERSION, USER_A, TEST_GROUP_ID, None).unwrap();
  let mut b = DaveSession::new(TEST_PROTOCOL_VERSION, USER_B, TEST_GROUP_ID, None).unwrap();
  a.set_external_sender(&external_sender.marshalled_external_sender())
    .unwrap();
  b.set_external_sender(&external_sender.marshalled_external_sender())
    .unwrap();
  assert_eq!(a.protocol_version().get(), 1);
  assert_eq!(b.protocol_version().get(), 1);

  let proposal = external_sender.propose_add(0, &b.create_key_package().unwrap());
  let commit_welcome = a
    .process_proposals(
      ProposalsOperationType::APPEND,
      &proposal,
      Some(&[USER_A, USER_B]),
    )
    .unwrap()
    .expect("a commit should be produced");

  assert!(a.process_commit(&commit_welcome.commit, None).unwrap());
  b.process_welcome(&commit_welcome.welcome.unwrap(), Some(&[USER_A, USER_B]))
    .unwrap();

  for session in [&a, &b] {
    let user_ids: HashSet<u64> = session.get_user_ids().unwrap().into_iter().collect();
    assert_eq!(user_ids, HashSet::from([USER_A, USER_B]));
  }

  let authenticator_a = a.get_epoch_authenticator().unwrap().as_slice();
  assert!(!authenticator_a.is_empty());
  assert_eq!(
    authenticator_a,
    b.get_epoch_authenticator().unwrap().as_slice()
  );

  let pairwise_fingerprint_a = a.get_pairwise_fingerprint(0, USER_B).unwrap();
  assert_eq!(pairwise_fingerprint_a.len(), 64);
  assert_eq!(
    pairwise_fingerprint_a,
    b.get_pairwise_fingerprint(0, USER_A).unwrap()
  );

  a.prepare_transition(0, 1).unwrap();
  b.prepare_transition(0, 1).unwrap();
  assert!(a.can_encrypt());

  let frame = from_hex(RANDOM_BYTES);
  let encrypted_frame = a.encrypt_opus(&frame).unwrap().into_owned();
  assert!(encrypted_frame.len() > frame.len());
  assert_ne!(encrypted_frame[..frame.len()], frame);

  let decrypted_frame = b
    .decrypt(USER_A, MediaType::AUDIO, &encrypted_frame)
    .unwrap();
  assert_eq!(decrypted_frame, frame);

  // a session has no decryptor for its own user
  assert!(matches!(
    a.decrypt(USER_A, MediaType::AUDIO, &encrypted_frame),
    Err(DecryptError::NoDecryptorForUser)
  ));

  let encryption_stats = a.get_encryption_stats(Some(MediaType::AUDIO)).unwrap();
  assert_eq!(encryption_stats.successes, 1);
  assert_eq!(encryption_stats.failures, 0);
  assert_eq!(encryption_stats.attempts, 1);
  assert_eq!(encryption_stats.max_attempts, 1);
  assert_eq!(encryption_stats.missing_keys, 0);

  let decryption_stats = b
    .get_decryption_stats(USER_A, MediaType::AUDIO)
    .unwrap()
    .unwrap();
  assert_eq!(decryption_stats.successes, 1);
  assert_eq!(decryption_stats.failures, 0);
  assert_eq!(decryption_stats.attempts, 1);
  assert_eq!(decryption_stats.missing_keys, 0);
  assert_eq!(decryption_stats.invalid_nonces, 0);
}

/// libdave: [`TestExceptions`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/capi/basic_tests.c#L672)
#[test]
fn pairwise_fingerprint_without_group_is_refused() {
  let session = DaveSession::new(TEST_PROTOCOL_VERSION, USER_A, TEST_GROUP_ID, None).unwrap();
  assert!(matches!(
    session.get_pairwise_fingerprint(0, USER_A),
    Err(GetPairwiseFingerprintError::NoEstablishedGroup)
  ));
}
