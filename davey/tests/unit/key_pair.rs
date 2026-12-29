//! Ported from libdave
//! [`cpp/test/persisted_key_pair_tests.cpp`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/persisted_key_pair_tests.cpp)
//! and
//! [`cpp/test/key_serialization_tests.cpp`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/key_serialization_tests.cpp)
//!
//! This crate has no persisted key store and no JWK serialization, a key pair is passed in as
//! bytes. Only the tests that apply to a passed in key pair are ported.

use openmls::prelude::*;

use crate::{DaveSession, SigningKeyPair};

use super::session::{TEST_GROUP_ID, TEST_PROTOCOL_VERSION, USER_A};

fn key_package_signature_key(session: &mut DaveSession) -> Vec<u8> {
  let key_package = session.create_key_package().unwrap();
  KeyPackageIn::tls_deserialize_exact_bytes(&key_package)
    .unwrap()
    .unverified_credential()
    .signature_key
    .as_slice()
    .to_vec()
}

/// A session without a key pair generates one, as libdave does when no persisted key is available.
///
/// libdave: [`PersistedKeyPairTests.SessionFallsBackToTransientKeyWithoutPersistentKeys`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/persisted_key_pair_tests.cpp#L225)
#[test]
fn session_generates_key_pair_when_none_is_supplied() {
  let mut first = DaveSession::new(TEST_PROTOCOL_VERSION, USER_A, TEST_GROUP_ID, None).unwrap();
  let mut second = DaveSession::new(TEST_PROTOCOL_VERSION, USER_A, TEST_GROUP_ID, None).unwrap();

  let first_key = key_package_signature_key(&mut first);
  assert_eq!(first_key.len(), 65);
  assert_ne!(first_key, key_package_signature_key(&mut second));
}

/// A signing key resolved by an earlier init must not shadow the supplied key pair.
///
/// libdave: [`PersistedKeyPairTests.SessionHonorsSuppliedTransientKeyOnReinit`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/persisted_key_pair_tests.cpp#L230)
#[test]
fn session_honors_supplied_key_pair_on_reinit() {
  let mut session = DaveSession::new(TEST_PROTOCOL_VERSION, USER_A, TEST_GROUP_ID, None).unwrap();
  let first_key = key_package_signature_key(&mut session);

  let supplied_key_pair = SigningKeyPair::generate();
  session
    .reinit(
      TEST_PROTOCOL_VERSION,
      USER_A,
      TEST_GROUP_ID,
      Some(&supplied_key_pair),
    )
    .unwrap();

  let key = key_package_signature_key(&mut session);
  assert_eq!(key, supplied_key_pair.public);
  assert_ne!(key, first_key);

  // without a key pair, a reinit must not keep using the supplied one either
  session
    .reinit(TEST_PROTOCOL_VERSION, USER_A, TEST_GROUP_ID, None)
    .unwrap();
  assert_ne!(
    key_package_signature_key(&mut session),
    supplied_key_pair.public
  );
}

/// libdave: [`KeySerializationTests.SigningKeyJwkRoundTrip`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/key_serialization_tests.cpp#L24)
#[test]
fn signing_key_pair_round_trip() {
  let key_pair = SigningKeyPair::generate();
  let restored = SigningKeyPair {
    private: key_pair.private.clone(),
    public: key_pair.public.clone(),
  };

  let mut session = DaveSession::new(
    TEST_PROTOCOL_VERSION,
    USER_A,
    TEST_GROUP_ID,
    Some(&restored),
  )
  .unwrap();
  assert_eq!(key_package_signature_key(&mut session), key_pair.public);
}

/// libdave returns no key for a serialized key it cannot parse. A key pair is only bytes here, so
/// the equivalent is that a session does not start with a key pair it cannot sign with.
///
/// libdave: [`KeySerializationTests.SigningKeyFromInvalidJwkReturnsNull`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/key_serialization_tests.cpp#L38)
#[test]
fn invalid_signing_key_pair_is_rejected() {
  let valid = SigningKeyPair::generate();

  let mut failures = Vec::new();
  for (name, private, public) in [
    ("empty", vec![], vec![]),
    ("not a key", b"not a key".to_vec(), b"not a key".to_vec()),
    ("empty private key", vec![], valid.public.clone()),
    ("zero private key", vec![0; 32], valid.public.clone()),
    (
      "short private key",
      valid.private[1..].to_vec(),
      valid.public.clone(),
    ),
  ] {
    let key_pair = SigningKeyPair { private, public };
    let outcome = std::panic::catch_unwind(|| {
      let mut session = DaveSession::new(
        TEST_PROTOCOL_VERSION,
        USER_A,
        TEST_GROUP_ID,
        Some(&key_pair),
      )
      .map_err(|error| format!("new: {error}"))?;
      session
        .create_key_package()
        .map_err(|error| format!("create_key_package: {error}"))?;
      Ok::<(), String>(())
    });
    match outcome {
      Ok(Err(_)) => {}
      Ok(Ok(())) => failures.push(format!("{name}: accepted")),
      Err(_) => failures.push(format!("{name}: panicked")),
    }
  }
  assert!(
    failures.is_empty(),
    "invalid key pairs were not rejected:\n  {}",
    failures.join("\n  ")
  );
}
