//! Ported from libdave
//! [`cpp/test/mls_session_tests.cpp`](https://github.com/discord/libdave/blob/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169/cpp/test/mls_session_tests.cpp)

use std::{collections::HashSet, num::NonZeroU16};

use openmls::prelude::{tls_codec::Serialize, *};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;

use crate::{
  CommitWelcome, DaveSession, ProposalsOperationType,
  errors::{
    ProcessCommitError, ProcessProposalsError, ProcessWelcomeError, SetExternalSenderError,
  },
};

pub(super) const TEST_PROTOCOL_VERSION: NonZeroU16 = NonZeroU16::new(1).unwrap();
pub(super) const TEST_GROUP_ID: u64 = 1234567890;
const OTHER_GROUP_ID: u64 = 9876543210;

pub(super) const USER_A: u64 = 1234123412341234;
pub(super) const USER_B: u64 = 5678567856785678;
const USER_C: u64 = 9012901290129012;
const USER_D: u64 = 3456345634563456;
const USER_E: u64 = 7890789078907890;
const USER_F: u64 = 2345234523452345;

/// Plays the role of the voice gateway's external sender.
///
/// libdave: `ExternalSender` in
/// [`cpp/test/external_sender.cpp`](https://github.com/discord/libdave/blob/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169/cpp/test/external_sender.cpp)
pub(super) struct TestExternalSender {
  provider: OpenMlsRustCrypto,
  group_id: GroupId,
  signer: SignatureKeyPair,
  external_sender: ExternalSender,
}

impl TestExternalSender {
  pub(super) fn new(group_id: u64) -> Self {
    let ciphersuite = Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256;
    let signer = SignatureKeyPair::new(ciphersuite.signature_algorithm()).unwrap();
    let external_sender = ExternalSender::new(
      signer.public().into(),
      BasicCredential::new(vec![0x00, 0x01, 0x01, 0x00]).into(),
    );

    Self {
      provider: OpenMlsRustCrypto::default(),
      group_id: GroupId::from_slice(&group_id.to_be_bytes()),
      signer,
      external_sender,
    }
  }

  pub(super) fn marshalled_external_sender(&self) -> Vec<u8> {
    self.external_sender.tls_serialize_detached().unwrap()
  }

  /// Returns the payload of an append [dave_mls_proposals (27)](https://daveprotocol.com/#dave_mls_proposals-27)
  /// message proposing to add the owner of `key_package`.
  pub(super) fn propose_add(&self, epoch: u64, key_package: &[u8]) -> Vec<u8> {
    let key_package = KeyPackageIn::tls_deserialize_exact_bytes(key_package)
      .unwrap()
      .validate(self.provider.crypto(), ProtocolVersion::Mls10)
      .unwrap();

    let message = ExternalProposal::new_add::<OpenMlsRustCrypto>(
      key_package,
      self.group_id.clone(),
      GroupEpoch::from(epoch),
      &self.signer,
      SenderExtensionIndex::new(0),
    )
    .unwrap();

    VLBytes::new(message.tls_serialize_detached().unwrap())
      .tls_serialize_detached()
      .unwrap()
  }

  /// Returns the payload of an append [dave_mls_proposals (27)](https://daveprotocol.com/#dave_mls_proposals-27)
  /// message proposing to remove the member at `leaf_index`.
  fn propose_remove(&self, epoch: u64, leaf_index: LeafNodeIndex) -> Vec<u8> {
    let message = ExternalProposal::new_remove::<OpenMlsRustCrypto>(
      leaf_index,
      self.group_id.clone(),
      GroupEpoch::from(epoch),
      &self.signer,
      SenderExtensionIndex::new(0),
    )
    .unwrap();

    VLBytes::new(message.tls_serialize_detached().unwrap())
      .tls_serialize_detached()
      .unwrap()
  }
}

/// libdave: `TestSession::InitAndSetExternalSender` in
/// [`cpp/test/mls_session_tests.cpp`](https://github.com/discord/libdave/blob/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169/cpp/test/mls_session_tests.cpp#L44-L48)
fn init_and_set_external_sender(
  user_id: u64,
  external_sender: &TestExternalSender,
  group_id: u64,
) -> DaveSession {
  let mut session = DaveSession::new(TEST_PROTOCOL_VERSION, user_id, group_id, None).unwrap();
  session
    .set_external_sender(&external_sender.marshalled_external_sender())
    .unwrap();
  session
}

/// [`cpp/test/mls_session_tests.cpp`](https://github.com/discord/libdave/blob/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169/cpp/test/mls_session_tests.cpp#L71-L89)
fn propose_add_and_commit(
  external_sender: &TestExternalSender,
  creator: &mut DaveSession,
  joiner: &mut DaveSession,
) -> CommitWelcome {
  let key_package = joiner.create_key_package().unwrap();
  let proposal = external_sender.propose_add(0, &key_package);

  creator
    .process_proposals(
      ProposalsOperationType::APPEND,
      &proposal,
      Some(&[creator.user_id(), joiner.user_id()]),
    )
    .unwrap()
    .expect("a commit should be produced")
}

/// [`cpp/test/mls_session_tests.cpp`](https://github.com/discord/libdave/blob/6396c90a/cpp/test/mls_session_tests.cpp#L94-L109)
fn establish_group(
  external_sender: &TestExternalSender,
  creator: &mut DaveSession,
  joiner: &mut DaveSession,
) {
  let commit_welcome = propose_add_and_commit(external_sender, creator, joiner);
  assert!(
    creator
      .process_commit(&commit_welcome.commit, None)
      .unwrap()
  );
  joiner
    .process_welcome(
      &commit_welcome
        .welcome
        .expect("a welcome should be produced"),
      Some(&[creator.user_id(), joiner.user_id()]),
    )
    .unwrap();
}

/// [`cpp/test/mls_session_tests.cpp`](https://github.com/discord/libdave/blob/6396c90a/cpp/test/mls_session_tests.cpp#L113-L124)
fn prepare_commit(
  committer: &mut DaveSession,
  proposals: &[u8],
  recognized_user_ids: &[u64],
) -> Vec<u8> {
  committer
    .process_proposals(
      ProposalsOperationType::APPEND,
      proposals,
      Some(recognized_user_ids),
    )
    .unwrap()
    .expect("a commit should be produced")
    .commit
}

/// libdave: [`MlsSessionTests.SessionJoinViaCommitAndWelcome`](https://github.com/discord/libdave/blob/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169/cpp/test/mls_session_tests.cpp#L95)
#[test]
fn join_via_commit_and_welcome() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = init_and_set_external_sender(USER_A, &external_sender, TEST_GROUP_ID);
  let mut b = init_and_set_external_sender(USER_B, &external_sender, TEST_GROUP_ID);

  let commit_welcome = propose_add_and_commit(&external_sender, &mut a, &mut b);

  // the creator processes its own group-initialization commit
  assert!(a.process_commit(&commit_welcome.commit, None).unwrap());
  assert_eq!(a.get_user_ids().unwrap().len(), 2);

  b.process_welcome(
    &commit_welcome
      .welcome
      .expect("a welcome should be produced"),
    Some(&[USER_A, USER_B]),
  )
  .unwrap();
  assert_eq!(b.get_user_ids().unwrap().len(), 2);

  let authenticator_a = a.get_epoch_authenticator().unwrap().as_slice();
  let authenticator_b = b.get_epoch_authenticator().unwrap().as_slice();
  assert!(!authenticator_a.is_empty());
  assert_eq!(authenticator_a, authenticator_b);
}

/// libdave: [`MlsSessionTests.SessionWelcomeRejectsUnrecognizedRosterUser`](https://github.com/discord/libdave/blob/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169/cpp/test/mls_session_tests.cpp#L122)
#[test]
fn welcome_rejects_unrecognized_roster_user() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = init_and_set_external_sender(USER_A, &external_sender, TEST_GROUP_ID);
  let mut b = init_and_set_external_sender(USER_B, &external_sender, TEST_GROUP_ID);

  let commit_welcome = propose_add_and_commit(&external_sender, &mut a, &mut b);

  // the welcomed group's roster includes user A, which b does not recognize
  // libdave: "Welcome message lists unrecognized user ID"
  assert!(matches!(
    b.process_welcome(&commit_welcome.welcome.unwrap(), Some(&[USER_B])),
    Err(ProcessWelcomeError::UnrecognizedUser(USER_A))
  ));
}

/// libdave: [`MlsSessionTests.SessionWelcomeRejectsMismatchedGroupId`](https://github.com/discord/libdave/blob/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169/cpp/test/mls_session_tests.cpp#L139)
#[test]
fn welcome_rejects_mismatched_group_id() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = init_and_set_external_sender(USER_A, &external_sender, TEST_GROUP_ID);

  // b was initialized for a different group than the welcome is for
  let mut b = init_and_set_external_sender(USER_B, &external_sender, OTHER_GROUP_ID);

  let commit_welcome = propose_add_and_commit(&external_sender, &mut a, &mut b);

  // libdave: "Unexpected group ID in Welcome"
  assert!(matches!(
    b.process_welcome(&commit_welcome.welcome.unwrap(), Some(&[USER_A, USER_B])),
    Err(ProcessWelcomeError::UnexpectedGroupId)
  ));
}

/// libdave: [`MlsSessionTests.SessionCommitBeforeWelcomeIsRejected`](https://github.com/discord/libdave/blob/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169/cpp/test/mls_session_tests.cpp#L157)
#[test]
fn commit_before_welcome_is_rejected() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = init_and_set_external_sender(USER_A, &external_sender, TEST_GROUP_ID);
  let mut b = init_and_set_external_sender(USER_B, &external_sender, TEST_GROUP_ID);
  let mut c = init_and_set_external_sender(USER_C, &external_sender, TEST_GROUP_ID);

  // a prepares the winning group-initialization commit (adding b)
  let commit_welcome_a = propose_add_and_commit(&external_sender, &mut a, &mut b);

  // b also processed proposals for its own pending group (adding c), so it
  // has a prepared commit of its own that does not match a's
  propose_add_and_commit(&external_sender, &mut b, &mut c);

  // b has not been welcomed into any group, so a's commit must be rejected
  // rather than applied to b's unrelated pending group
  // libdave: "Unexpected commit before welcome"
  assert!(matches!(
    b.process_commit(&commit_welcome_a.commit, None),
    Err(ProcessCommitError::CommitBeforeWelcome)
  ));
}

/// libdave: [`MlsSessionTests.SessionOwnCommitMustMatchPreparedCommit`](https://github.com/discord/libdave/blob/6396c90a/cpp/test/mls_session_tests.cpp#L218)
#[test]
fn own_commit_must_match_prepared_commit() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = init_and_set_external_sender(USER_A, &external_sender, TEST_GROUP_ID);
  let mut b = init_and_set_external_sender(USER_B, &external_sender, TEST_GROUP_ID);
  let mut c = init_and_set_external_sender(USER_C, &external_sender, TEST_GROUP_ID);
  let mut d = init_and_set_external_sender(USER_D, &external_sender, TEST_GROUP_ID);

  establish_group(&external_sender, &mut a, &mut b);

  let propose_add_c = external_sender.propose_add(1, &c.create_key_package().unwrap());
  let first_commit = prepare_commit(&mut a, &propose_add_c, &[USER_A, USER_B, USER_C]);

  // a second commit for the same epoch replaces a's pending commit
  let propose_add_d = external_sender.propose_add(1, &d.create_key_package().unwrap());
  let second_commit = prepare_commit(&mut a, &propose_add_d, &[USER_A, USER_B, USER_C, USER_D]);
  assert_ne!(first_commit, second_commit);

  b.process_proposals(
    ProposalsOperationType::APPEND,
    &propose_add_c,
    Some(&[USER_A, USER_B, USER_C]),
  )
  .unwrap()
  .expect("a commit should be produced");
  assert!(b.process_commit(&first_commit, None).unwrap());
  let user_ids_b: HashSet<u64> = b.get_user_ids().unwrap().into_iter().collect();
  assert_eq!(user_ids_b, HashSet::from([USER_A, USER_B, USER_C]));

  // a's pending commit has the group, epoch and leaf index the first commit would produce, but
  // it is the result of the second commit
  // libdave: "Handle own commits with caching"
  assert!(matches!(
    a.process_commit(&first_commit, None),
    Err(ProcessCommitError::OwnCommitMismatch)
  ));
}

/// libdave: [`MlsSessionTests.SessionOwnLatestPreparedCommitUsesCachedState`](https://github.com/discord/libdave/blob/6396c90a/cpp/test/mls_session_tests.cpp#L258)
#[test]
fn own_latest_prepared_commit_uses_cached_state() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = init_and_set_external_sender(USER_A, &external_sender, TEST_GROUP_ID);
  let mut b = init_and_set_external_sender(USER_B, &external_sender, TEST_GROUP_ID);
  let mut c = init_and_set_external_sender(USER_C, &external_sender, TEST_GROUP_ID);
  let mut d = init_and_set_external_sender(USER_D, &external_sender, TEST_GROUP_ID);

  establish_group(&external_sender, &mut a, &mut b);

  let propose_add_c = external_sender.propose_add(1, &c.create_key_package().unwrap());
  prepare_commit(&mut a, &propose_add_c, &[USER_A, USER_B, USER_C]);

  let propose_add_d = external_sender.propose_add(1, &d.create_key_package().unwrap());
  let second_commit = prepare_commit(&mut a, &propose_add_d, &[USER_A, USER_B, USER_C, USER_D]);

  b.process_proposals(
    ProposalsOperationType::APPEND,
    &propose_add_c,
    Some(&[USER_A, USER_B, USER_C]),
  )
  .unwrap()
  .expect("a commit should be produced");
  b.process_proposals(
    ProposalsOperationType::APPEND,
    &propose_add_d,
    Some(&[USER_A, USER_B, USER_C, USER_D]),
  )
  .unwrap()
  .expect("a commit should be produced");
  assert!(b.process_commit(&second_commit, None).unwrap());
  let user_ids_b: HashSet<u64> = b.get_user_ids().unwrap().into_iter().collect();
  assert_eq!(user_ids_b, HashSet::from([USER_A, USER_B, USER_C, USER_D]));

  assert!(a.process_commit(&second_commit, None).unwrap());
  let user_ids_a: HashSet<u64> = a.get_user_ids().unwrap().into_iter().collect();
  assert_eq!(user_ids_a, user_ids_b);

  let authenticator_a = a.get_epoch_authenticator().unwrap().as_slice();
  assert!(!authenticator_a.is_empty());
  assert_eq!(
    authenticator_a,
    b.get_epoch_authenticator().unwrap().as_slice()
  );
}

/// libdave: [`MlsSessionTests.SessionOwnEarlierPreparedCommitUsesItsCachedState`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/mls_session_tests.cpp#L348)
#[test]
fn own_earlier_prepared_commit_uses_its_cached_state() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = init_and_set_external_sender(USER_A, &external_sender, TEST_GROUP_ID);
  let mut b = init_and_set_external_sender(USER_B, &external_sender, TEST_GROUP_ID);
  let mut c = init_and_set_external_sender(USER_C, &external_sender, TEST_GROUP_ID);
  let mut d = init_and_set_external_sender(USER_D, &external_sender, TEST_GROUP_ID);

  establish_group(&external_sender, &mut a, &mut b);

  let propose_add_c = external_sender.propose_add(1, &c.create_key_package().unwrap());
  let first_commit = prepare_commit(&mut a, &propose_add_c, &[USER_A, USER_B, USER_C]);

  let propose_add_d = external_sender.propose_add(1, &d.create_key_package().unwrap());
  let second_commit = prepare_commit(&mut a, &propose_add_d, &[USER_A, USER_B, USER_C, USER_D]);
  assert_ne!(first_commit, second_commit);

  // d leaves before being added, so the first commit again covers exactly what is queued
  let revoke_add_d = revoke_last_queued_proposal(&a);
  a.process_proposals(ProposalsOperationType::REVOKE, &revoke_add_d, None)
    .unwrap()
    .expect("a commit should be produced");

  prepare_commit(&mut b, &propose_add_c, &[USER_A, USER_B, USER_C]);
  assert!(b.process_commit(&first_commit, None).unwrap());
  let user_ids_b: HashSet<u64> = b.get_user_ids().unwrap().into_iter().collect();
  assert_eq!(user_ids_b, HashSet::from([USER_A, USER_B, USER_C]));

  // the voice gateway selected a's first commit even though a has since prepared two more
  assert!(a.process_commit(&first_commit, None).unwrap());
  let user_ids_a: HashSet<u64> = a.get_user_ids().unwrap().into_iter().collect();
  assert_eq!(user_ids_a, user_ids_b);

  let authenticator_a = a.get_epoch_authenticator().unwrap().as_slice();
  assert!(!authenticator_a.is_empty());
  assert_eq!(
    authenticator_a,
    b.get_epoch_authenticator().unwrap().as_slice()
  );

  // retained commits do not outlive the epoch they were prepared for
  assert!(a.process_commit(&second_commit, None).is_err());
}

/// Like [`own_earlier_prepared_commit_uses_its_cached_state`], but with commits that carry an
/// update path. openmls signs deterministically, so two commits of the same add proposals are
/// identical and the test above cannot tell an earlier commit from the latest one.
#[test]
fn own_earlier_prepared_commit_with_update_path_uses_its_cached_state() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let (mut a, mut b) = established_group_of_three(&external_sender);

  // removing a member gives the commit an update path, which is different each time
  let propose_remove_c = external_sender.propose_remove(2, LeafNodeIndex::new(2));
  let first_commit = prepare_commit(&mut a, &propose_remove_c, &[USER_A, USER_B, USER_C]);
  let second_commit = prepare_commit(&mut a, &empty_append(), &[USER_A, USER_B, USER_C]);
  assert_ne!(first_commit, second_commit);

  prepare_commit(&mut b, &propose_remove_c, &[USER_A, USER_B, USER_C]);
  assert!(b.process_commit(&first_commit, None).unwrap());

  // the voice gateway selected a's first commit even though a has since prepared another
  assert!(a.process_commit(&first_commit, None).unwrap());
  let user_ids_a: HashSet<u64> = a.get_user_ids().unwrap().into_iter().collect();
  assert_eq!(user_ids_a, HashSet::from([USER_A, USER_B]));
  assert_eq!(
    a.get_epoch_authenticator().unwrap().as_slice(),
    b.get_epoch_authenticator().unwrap().as_slice()
  );
}

/// libdave: [`MlsSessionTests.SessionOwnCommitReferencingRevokedProposalIsRejected`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/mls_session_tests.cpp#L399)
#[test]
fn own_commit_referencing_revoked_proposal_is_rejected() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = init_and_set_external_sender(USER_A, &external_sender, TEST_GROUP_ID);
  let mut b = init_and_set_external_sender(USER_B, &external_sender, TEST_GROUP_ID);
  let mut c = init_and_set_external_sender(USER_C, &external_sender, TEST_GROUP_ID);
  let mut d = init_and_set_external_sender(USER_D, &external_sender, TEST_GROUP_ID);

  establish_group(&external_sender, &mut a, &mut b);

  let propose_add_c = external_sender.propose_add(1, &c.create_key_package().unwrap());
  let first_commit = prepare_commit(&mut a, &propose_add_c, &[USER_A, USER_B, USER_C]);

  let propose_add_d = external_sender.propose_add(1, &d.create_key_package().unwrap());
  let second_commit = prepare_commit(&mut a, &propose_add_d, &[USER_A, USER_B, USER_C, USER_D]);

  let revoke_add_d = revoke_last_queued_proposal(&a);
  a.process_proposals(ProposalsOperationType::REVOKE, &revoke_add_d, None)
    .unwrap()
    .expect("a commit should be produced");

  prepare_commit(&mut b, &propose_add_c, &[USER_A, USER_B, USER_C]);
  prepare_commit(&mut b, &propose_add_d, &[USER_A, USER_B, USER_C, USER_D]);
  b.process_proposals(ProposalsOperationType::REVOKE, &revoke_add_d, None)
    .unwrap()
    .expect("a commit should be produced");

  // the second commit still references the add of d, which has since been revoked, so a must
  // reject it just as any other member does
  // libdave: "Commit does not cover queued proposals"
  assert!(matches!(
    a.process_commit(&second_commit, None),
    Err(ProcessCommitError::OwnCommitMismatch)
  ));
  assert!(b.process_commit(&second_commit, None).is_err());

  // the first commit only references the add of c and remains valid after the revocation
  assert!(b.process_commit(&first_commit, None).unwrap());
  let user_ids_b: HashSet<u64> = b.get_user_ids().unwrap().into_iter().collect();
  assert_eq!(user_ids_b, HashSet::from([USER_A, USER_B, USER_C]));

  assert!(a.process_commit(&first_commit, None).unwrap());
  let user_ids_a: HashSet<u64> = a.get_user_ids().unwrap().into_iter().collect();
  assert_eq!(user_ids_a, user_ids_b);

  let authenticator_a = a.get_epoch_authenticator().unwrap().as_slice();
  assert!(!authenticator_a.is_empty());
  assert_eq!(
    authenticator_a,
    b.get_epoch_authenticator().unwrap().as_slice()
  );
}

/// libdave: [`MlsSessionTests.SessionRetainsBoundedOutboundCommits`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/mls_session_tests.cpp#L455)
#[test]
fn retains_bounded_outbound_commits() {
  // libdave: `Session::kMaxRetainedOutboundCommits`
  const MAX_RETAINED_OUTBOUND_COMMITS: usize = 16;

  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let (mut a, mut b) = established_group_of_three(&external_sender);

  // libdave commits an add here, as mlspp signs with a random nonce. openmls signs
  // deterministically, so only a commit with an update path is distinct each time
  let propose_remove_c = external_sender.propose_remove(2, LeafNodeIndex::new(2));

  // two more commits than the cap, all covering a's queue
  let mut commits: Vec<Vec<u8>> = Vec::new();
  while commits.len() < MAX_RETAINED_OUTBOUND_COMMITS + 2 {
    let proposals = if commits.is_empty() {
      propose_remove_c.clone()
    } else {
      // an empty append makes a prepare a distinct commit of the same queued proposal each time
      empty_append()
    };
    let commit = prepare_commit(&mut a, &proposals, &[USER_A, USER_B, USER_C]);
    assert!(!commits.contains(&commit));
    commits.push(commit);
  }

  // the first two were evicted
  // libdave: "Handle own commits with caching"
  assert!(a.process_commit(&commits[1], None).is_err());

  prepare_commit(&mut b, &propose_remove_c, &[USER_A, USER_B, USER_C]);
  assert!(b.process_commit(&commits[2], None).unwrap());
  let user_ids_b: HashSet<u64> = b.get_user_ids().unwrap().into_iter().collect();
  assert_eq!(user_ids_b, HashSet::from([USER_A, USER_B]));

  assert!(a.process_commit(&commits[2], None).unwrap());
  let user_ids_a: HashSet<u64> = a.get_user_ids().unwrap().into_iter().collect();
  assert_eq!(user_ids_a, user_ids_b);

  let authenticator_a = a.get_epoch_authenticator().unwrap().as_slice();
  assert!(!authenticator_a.is_empty());
  assert_eq!(
    authenticator_a,
    b.get_epoch_authenticator().unwrap().as_slice()
  );
}

/// A group of a, b and c at epoch 2, returning the sessions of a and b.
fn established_group_of_three(external_sender: &TestExternalSender) -> (DaveSession, DaveSession) {
  let mut a = init_and_set_external_sender(USER_A, external_sender, TEST_GROUP_ID);
  let mut b = init_and_set_external_sender(USER_B, external_sender, TEST_GROUP_ID);
  let mut c = init_and_set_external_sender(USER_C, external_sender, TEST_GROUP_ID);

  establish_group(external_sender, &mut a, &mut b);

  let propose_add_c = external_sender.propose_add(1, &c.create_key_package().unwrap());
  prepare_commit(&mut b, &propose_add_c, &[USER_A, USER_B, USER_C]);
  let add_commit = prepare_commit(&mut a, &propose_add_c, &[USER_A, USER_B, USER_C]);
  assert!(a.process_commit(&add_commit, None).unwrap());
  assert!(b.process_commit(&add_commit, None).unwrap());

  (a, b)
}

/// An append of no proposals, which makes a session commit its queued proposals again.
fn empty_append() -> Vec<u8> {
  VLBytes::new(Vec::new()).tls_serialize_detached().unwrap()
}

/// A revoke of the proposal a session queued last.
fn revoke_last_queued_proposal(session: &DaveSession) -> Vec<u8> {
  let proposal_ref = session
    .group()
    .unwrap()
    .pending_proposals()
    .last()
    .unwrap()
    .proposal_reference_ref()
    .tls_serialize_detached()
    .unwrap();
  VLBytes::new(proposal_ref).tls_serialize_detached().unwrap()
}

/// libdave: [`MlsSessionTests.SessionCommitRejectsAddOfNoLongerRecognizedUser`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/mls_session_tests.cpp#L585)
#[test]
fn commit_rejects_add_of_no_longer_recognized_user() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = init_and_set_external_sender(USER_A, &external_sender, TEST_GROUP_ID);
  let mut b = init_and_set_external_sender(USER_B, &external_sender, TEST_GROUP_ID);
  let mut c = init_and_set_external_sender(USER_C, &external_sender, TEST_GROUP_ID);
  establish_group(&external_sender, &mut a, &mut b);

  let proposal = external_sender.propose_add(1, &c.create_key_package().unwrap());
  prepare_commit(&mut a, &proposal, &[USER_A, USER_B, USER_C]);
  let commit_b = prepare_commit(&mut b, &proposal, &[USER_A, USER_B, USER_C]);

  // c disconnects after a queued its add, but the gateway announces b's commit anyway
  // libdave: "Unexpected user ID in add proposal", "Commit includes invalid queued proposal"
  assert!(matches!(
    a.process_commit(&commit_b, Some(&[USER_A, USER_B])),
    Err(ProcessCommitError::UnexpectedUser(USER_C))
  ));
  assert!(!a.get_user_ids().unwrap().contains(&USER_C));

  assert!(
    b.process_commit(&commit_b, Some(&[USER_A, USER_B, USER_C]))
      .unwrap()
  );
  assert!(b.get_user_ids().unwrap().contains(&USER_C));
}

/// libdave: [`MlsSessionTests.SessionOwnCommitRejectsAddOfNoLongerRecognizedUser`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/mls_session_tests.cpp#L617)
#[test]
fn own_commit_rejects_add_of_no_longer_recognized_user() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = init_and_set_external_sender(USER_A, &external_sender, TEST_GROUP_ID);
  let mut b = init_and_set_external_sender(USER_B, &external_sender, TEST_GROUP_ID);
  let mut c = init_and_set_external_sender(USER_C, &external_sender, TEST_GROUP_ID);
  establish_group(&external_sender, &mut a, &mut b);

  let proposal = external_sender.propose_add(1, &c.create_key_package().unwrap());
  let commit_a = prepare_commit(&mut a, &proposal, &[USER_A, USER_B, USER_C]);

  // libdave: "Unexpected user ID in add proposal", "Commit includes invalid queued proposal"
  assert!(matches!(
    a.process_commit(&commit_a, Some(&[USER_A, USER_B])),
    Err(ProcessCommitError::UnexpectedUser(USER_C))
  ));
  assert!(!a.get_user_ids().unwrap().contains(&USER_C));
}

/// Like [`own_commit_rejects_add_of_no_longer_recognized_user`], but for an own commit that is
/// no longer the latest one.
#[test]
fn own_earlier_commit_rejects_add_of_no_longer_recognized_user() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let (mut a, _b) = established_group_of_three(&external_sender);
  let mut d = init_and_set_external_sender(USER_D, &external_sender, TEST_GROUP_ID);

  // the removal gives the commits an update path, so the latest commit differs from the earlier one
  let propose_remove_c = external_sender.propose_remove(2, LeafNodeIndex::new(2));
  let propose_add_d = external_sender.propose_add(2, &d.create_key_package().unwrap());
  let everyone = [USER_A, USER_B, USER_C, USER_D];
  prepare_commit(&mut a, &propose_remove_c, &everyone);
  let earlier_commit = prepare_commit(&mut a, &propose_add_d, &everyone);
  let latest_commit = prepare_commit(&mut a, &empty_append(), &everyone);
  assert_ne!(earlier_commit, latest_commit);

  assert!(matches!(
    a.process_commit(&earlier_commit, Some(&[USER_A, USER_B, USER_C])),
    Err(ProcessCommitError::UnexpectedUser(USER_D))
  ));
  assert!(!a.get_user_ids().unwrap().contains(&USER_D));
}

/// libdave: [`MlsSessionTests.SessionCommitAcceptsExistingUnrecognizedLeaf`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/mls_session_tests.cpp#L640)
#[test]
fn commit_accepts_existing_unrecognized_leaf() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = init_and_set_external_sender(USER_A, &external_sender, TEST_GROUP_ID);
  let mut b = init_and_set_external_sender(USER_B, &external_sender, TEST_GROUP_ID);
  let mut c = init_and_set_external_sender(USER_C, &external_sender, TEST_GROUP_ID);
  establish_group(&external_sender, &mut a, &mut b);

  // b is no longer recognized, but the commit leaves b's leaf in place
  let proposal = external_sender.propose_add(1, &c.create_key_package().unwrap());
  let commit_a = prepare_commit(&mut a, &proposal, &[USER_A, USER_C]);

  assert!(
    a.process_commit(&commit_a, Some(&[USER_A, USER_C]))
      .unwrap()
  );
}

/// libdave: [`MlsSessionTests.SessionCommitWithoutQueuedProposalsFails`](https://github.com/discord/libdave/blob/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169/cpp/test/mls_session_tests.cpp#L183)
#[test]
fn commit_without_queued_proposals_fails() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = init_and_set_external_sender(USER_A, &external_sender, TEST_GROUP_ID);
  let mut b = init_and_set_external_sender(USER_B, &external_sender, TEST_GROUP_ID);

  let commit_welcome = propose_add_and_commit(&external_sender, &mut a, &mut b);

  assert!(a.process_commit(&commit_welcome.commit, None).unwrap());

  // a is in an established group with no queued proposals; a replayed commit
  // is a hard failure that should request a reset, not a silent ignore
  // libdave: "ProcessCommit called without queued proposals"
  assert!(matches!(
    a.process_commit(&commit_welcome.commit, None),
    Err(ProcessCommitError::NoQueuedProposals)
  ));
}

/// libdave: [`MlsSessionTests.SessionCommitWithoutAnyStateIsIgnored`](https://github.com/discord/libdave/blob/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169/cpp/test/mls_session_tests.cpp#L204)
#[test]
fn commit_without_any_state_is_ignored() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = init_and_set_external_sender(USER_A, &external_sender, TEST_GROUP_ID);
  let mut b = init_and_set_external_sender(USER_B, &external_sender, TEST_GROUP_ID);

  let commit_welcome = propose_add_and_commit(&external_sender, &mut a, &mut b);

  // a session with no pending or established state ignores in-flight commits
  // (e.g. during a reset) instead of failing and causing thrashing
  let mut fresh = DaveSession::new(TEST_PROTOCOL_VERSION, USER_C, TEST_GROUP_ID, None).unwrap();
  assert!(!fresh.process_commit(&commit_welcome.commit, None).unwrap());
}

/// libdave: [`MlsSessionTests.SessionSetExternalSenderAfterJoinReportsError`](https://github.com/discord/libdave/blob/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169/cpp/test/mls_session_tests.cpp#L223)
#[test]
fn set_external_sender_after_join_reports_error() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = init_and_set_external_sender(USER_A, &external_sender, TEST_GROUP_ID);
  let mut b = init_and_set_external_sender(USER_B, &external_sender, TEST_GROUP_ID);

  let commit_welcome = propose_add_and_commit(&external_sender, &mut a, &mut b);

  assert!(a.process_commit(&commit_welcome.commit, None).unwrap());

  assert!(matches!(
    a.set_external_sender(&external_sender.marshalled_external_sender()),
    Err(SetExternalSenderError::AlreadyInGroup)
  ));
}

/// libdave: [`MlsSessionTests.SessionChangedExternalSenderDiscardsPendingCommit`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/mls_session_tests.cpp#L1162)
#[test]
fn changed_external_sender_discards_pending_commit() {
  let old_external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let new_external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = init_and_set_external_sender(USER_A, &old_external_sender, TEST_GROUP_ID);
  let mut b = init_and_set_external_sender(USER_B, &old_external_sender, TEST_GROUP_ID);
  let mut c = init_and_set_external_sender(USER_C, &new_external_sender, TEST_GROUP_ID);

  let stale_commit_welcome = propose_add_and_commit(&old_external_sender, &mut a, &mut b);

  a.set_external_sender(&new_external_sender.marshalled_external_sender())
    .unwrap();

  assert!(!matches!(
    a.process_commit(&stale_commit_welcome.commit, None),
    Ok(true)
  ));

  let stale_proposal = old_external_sender.propose_add(0, &b.create_key_package().unwrap());
  assert!(
    a.process_proposals(
      ProposalsOperationType::APPEND,
      &stale_proposal,
      Some(&[USER_A, USER_B]),
    )
    .is_err()
  );

  establish_group(&new_external_sender, &mut a, &mut c);
}

/// libdave: [`MlsSessionTests.SessionRepeatedExternalSenderKeepsPendingCommit`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/mls_session_tests.cpp#L1187)
#[test]
fn repeated_external_sender_keeps_pending_commit() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = init_and_set_external_sender(USER_A, &external_sender, TEST_GROUP_ID);
  let mut b = init_and_set_external_sender(USER_B, &external_sender, TEST_GROUP_ID);

  let commit_welcome = propose_add_and_commit(&external_sender, &mut a, &mut b);

  a.set_external_sender(&external_sender.marshalled_external_sender())
    .unwrap();

  assert!(a.process_commit(&commit_welcome.commit, None).unwrap());
}

/// libdave: [`MlsSessionTests.SessionProposalsWithoutStateReportsError`](https://github.com/discord/libdave/blob/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169/cpp/test/mls_session_tests.cpp#L250)
#[test]
fn proposals_without_state_reports_error() {
  let mut session = DaveSession::new(TEST_PROTOCOL_VERSION, USER_A, TEST_GROUP_ID, None).unwrap();
  assert!(matches!(
    session.process_proposals(ProposalsOperationType::APPEND, &[], None),
    Err(ProcessProposalsError::NoGroup)
  ));
}

#[test]
fn own_commit_with_update_path_must_match_prepared_commit() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = init_and_set_external_sender(USER_A, &external_sender, TEST_GROUP_ID);
  let mut b = init_and_set_external_sender(USER_B, &external_sender, TEST_GROUP_ID);
  let mut c = init_and_set_external_sender(USER_C, &external_sender, TEST_GROUP_ID);

  establish_group(&external_sender, &mut a, &mut b);

  // removing a member gives the commit an update path
  let propose_remove_b = external_sender.propose_remove(1, b.own_leaf_index().unwrap());
  let first_commit = prepare_commit(&mut a, &propose_remove_b, &[USER_A, USER_B]);

  let propose_add_c = external_sender.propose_add(1, &c.create_key_package().unwrap());
  prepare_commit(&mut a, &propose_add_c, &[USER_A, USER_B, USER_C]);

  assert!(matches!(
    a.process_commit(&first_commit, None),
    Err(ProcessCommitError::OwnCommitMismatch)
  ));
}

#[test]
fn own_commit_with_revoked_proposal_must_match_prepared_commit() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = init_and_set_external_sender(USER_A, &external_sender, TEST_GROUP_ID);
  let mut b = init_and_set_external_sender(USER_B, &external_sender, TEST_GROUP_ID);
  let mut c = init_and_set_external_sender(USER_C, &external_sender, TEST_GROUP_ID);
  let mut d = init_and_set_external_sender(USER_D, &external_sender, TEST_GROUP_ID);

  establish_group(&external_sender, &mut a, &mut b);

  let propose_add_c = external_sender.propose_add(1, &c.create_key_package().unwrap());
  let first_commit = prepare_commit(&mut a, &propose_add_c, &[USER_A, USER_B, USER_C]);

  let proposal_ref = a
    .group()
    .unwrap()
    .pending_proposals()
    .next()
    .unwrap()
    .proposal_reference_ref()
    .tls_serialize_detached()
    .unwrap();
  let revoked = VLBytes::new(proposal_ref).tls_serialize_detached().unwrap();
  a.process_proposals(ProposalsOperationType::REVOKE, &revoked, None)
    .unwrap();

  let propose_add_d = external_sender.propose_add(1, &d.create_key_package().unwrap());
  let second_commit = prepare_commit(&mut a, &propose_add_d, &[USER_A, USER_B, USER_D]);

  assert!(matches!(
    a.process_commit(&first_commit, None),
    Err(ProcessCommitError::OwnCommitMismatch)
  ));
  assert!(a.process_commit(&second_commit, None).unwrap());
}

/// Processes an add proposal for `joiner` in an established group of `a` and `b`
fn add_member(
  external_sender: &TestExternalSender,
  a: &mut DaveSession,
  b: &mut DaveSession,
  joiner: &mut DaveSession,
) {
  let recognized_user_ids = [a.user_id(), b.user_id(), joiner.user_id()];
  let epoch = a.epoch().unwrap().as_u64();
  let proposal = external_sender.propose_add(epoch, &joiner.create_key_package().unwrap());
  let commit = prepare_commit(a, &proposal, &recognized_user_ids);
  prepare_commit(b, &proposal, &recognized_user_ids);
  assert!(a.process_commit(&commit, None).unwrap());
  assert!(b.process_commit(&commit, None).unwrap());
}

/// libdave: "Commit does not cover queued proposals"
#[test]
fn commit_must_cover_queued_proposals() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = init_and_set_external_sender(USER_A, &external_sender, TEST_GROUP_ID);
  let mut b = init_and_set_external_sender(USER_B, &external_sender, TEST_GROUP_ID);
  let mut c = init_and_set_external_sender(USER_C, &external_sender, TEST_GROUP_ID);
  let mut d = init_and_set_external_sender(USER_D, &external_sender, TEST_GROUP_ID);
  let everyone = [USER_A, USER_B, USER_C, USER_D];

  establish_group(&external_sender, &mut a, &mut b);
  add_member(&external_sender, &mut a, &mut b, &mut c);

  let propose_remove_c = external_sender.propose_remove(2, LeafNodeIndex::new(2));
  let propose_add_d = external_sender.propose_add(2, &d.create_key_package().unwrap());

  prepare_commit(&mut b, &propose_remove_c, &everyone);
  prepare_commit(&mut b, &propose_add_d, &everyone);

  // a leaves out the removal of c
  let partial_commit = prepare_commit(&mut a, &propose_add_d, &everyone);
  assert!(matches!(
    b.process_commit(&partial_commit, None),
    Err(ProcessCommitError::QueuedProposalsNotCovered)
  ));
  assert_eq!(b.epoch().unwrap().as_u64(), 2);

  // the rejected commit leaves the group usable for one that covers everything
  let full_commit = prepare_commit(&mut a, &propose_remove_c, &everyone);
  assert!(b.process_commit(&full_commit, None).unwrap());
  let user_ids: HashSet<u64> = b.get_user_ids().unwrap().into_iter().collect();
  assert_eq!(user_ids, HashSet::from([USER_A, USER_B, USER_D]));
}

/// Has a member that isn't using davey commit a queued proposal with `committed_user_id` as the
/// identity in its new leaf node, returning the result of another member processing the commit.
fn process_commit_with_identity(
  committed_user_id: u64,
) -> (Result<bool, ProcessCommitError>, HashSet<u64>) {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = init_and_set_external_sender(USER_A, &external_sender, TEST_GROUP_ID);
  let mut c = init_and_set_external_sender(USER_C, &external_sender, TEST_GROUP_ID);

  let provider = OpenMlsRustCrypto::default();
  let ciphersuite = a.ciphersuite();
  let signer = SignatureKeyPair::new(ciphersuite.signature_algorithm()).unwrap();
  let credential_for = |user_id: u64| CredentialWithKey {
    credential: BasicCredential::new(user_id.to_be_bytes().to_vec()).into(),
    signature_key: signer.public().into(),
  };

  // user b joins the group of a
  let key_package = KeyPackage::builder()
    .build(ciphersuite, &provider, &signer, credential_for(USER_B))
    .unwrap()
    .key_package()
    .tls_serialize_detached()
    .unwrap();
  let commit_welcome = a
    .process_proposals(
      ProposalsOperationType::APPEND,
      &external_sender.propose_add(0, &key_package),
      Some(&[USER_A, USER_B]),
    )
    .unwrap()
    .expect("a commit should be produced");
  assert!(a.process_commit(&commit_welcome.commit, None).unwrap());
  let mut b = StagedWelcome::new_from_welcome(
    &provider,
    &MlsGroupJoinConfig::builder()
      .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
      .build(),
    Welcome::tls_deserialize_exact_bytes(&commit_welcome.welcome.unwrap()).unwrap(),
    None,
  )
  .unwrap()
  .into_group(&provider)
  .unwrap();

  // both queue the same proposal
  let propose_add_c = external_sender.propose_add(1, &c.create_key_package().unwrap());
  prepare_commit(&mut a, &propose_add_c, &[USER_A, USER_B, USER_C]);
  let proposal: Vec<u8> = VLBytes::tls_deserialize_exact_bytes(&propose_add_c)
    .unwrap()
    .into();
  let message = MlsMessageIn::tls_deserialize_exact_bytes(&proposal)
    .unwrap()
    .try_into_protocol_message()
    .unwrap();
  let ProcessedMessageContent::ProposalMessage(proposal) = b
    .process_message(&provider, message)
    .unwrap()
    .into_content()
  else {
    panic!("message should be a proposal")
  };
  b.store_pending_proposal(provider.storage(), *proposal)
    .unwrap();

  let commit = b
    .commit_builder()
    .force_self_update(true)
    .leaf_node_parameters(
      LeafNodeParameters::builder()
        .with_credential_with_key(credential_for(committed_user_id))
        .build(),
    )
    .load_psks(provider.storage())
    .unwrap()
    .build(provider.rand(), provider.crypto(), &signer, |_| true)
    .unwrap()
    .stage_commit(&provider)
    .unwrap()
    .into_commit()
    .tls_serialize_detached()
    .unwrap();

  let result = a.process_commit(&commit, None);
  (result, a.get_user_ids().unwrap().into_iter().collect())
}

/// libdave: "Commit changes committer credential"
#[test]
fn commit_must_not_change_committer_credential() {
  let (result, user_ids) = process_commit_with_identity(USER_D);
  assert!(matches!(
    result,
    Err(ProcessCommitError::CommitterCredentialChanged)
  ));
  assert_eq!(user_ids, HashSet::from([USER_A, USER_B]));
}

#[test]
fn commit_with_update_path_keeps_committer_credential() {
  let (result, user_ids) = process_commit_with_identity(USER_B);
  assert!(result.unwrap());
  assert_eq!(user_ids, HashSet::from([USER_A, USER_B, USER_C]));
}

/// Returns the messages of a proposals payload
fn parse_proposals(proposals: &[u8]) -> Vec<u8> {
  VLBytes::tls_deserialize_exact_bytes(proposals)
    .unwrap()
    .into()
}

/// Joins the messages of several append payloads into a single payload.
///
/// libdave: `CombineProposals` in
/// [`cpp/test/mls_session_tests.cpp`](https://github.com/discord/libdave/blob/b5463c4/cpp/test/mls_session_tests.cpp#L154)
fn combine_proposals(batches: &[&[u8]]) -> Vec<u8> {
  let messages: Vec<u8> = batches
    .iter()
    .flat_map(|batch| parse_proposals(batch))
    .collect();
  VLBytes::new(messages).tls_serialize_detached().unwrap()
}

/// Returns a revoke payload for the proposals in an append payload.
///
/// libdave: `ExternalSender::Revoke` in
/// [`cpp/test/external_sender.cpp`](https://github.com/discord/libdave/blob/b5463c4/cpp/test/external_sender.cpp#L72)
fn revoke_payload(proposals: &[u8]) -> Vec<u8> {
  let provider = OpenMlsRustCrypto::default();
  let messages = parse_proposals(proposals);
  let mut remaining: &[u8] = &messages;
  let mut refs = Vec::new();
  while !remaining.is_empty() {
    let (_, leftover) = MlsMessageIn::tls_deserialize_bytes(remaining).unwrap();
    let message = &remaining[..remaining.len() - leftover.len()];
    remaining = leftover;

    // MLSMessage: version (2), wire format (2), PublicMessage
    // The authenticated content of an external sender's message is the wire format followed by
    // the public message, as it has no membership tag.
    let proposal_ref = hash_ref::make_proposal_ref(
      &message[2..],
      Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256,
      provider.crypto(),
    )
    .unwrap();
    refs.extend(proposal_ref.tls_serialize_detached().unwrap());
  }
  VLBytes::new(refs).tls_serialize_detached().unwrap()
}

fn append(
  session: &mut DaveSession,
  proposals: &[u8],
  recognized_user_ids: &[u64],
) -> Result<Option<CommitWelcome>, ProcessProposalsError> {
  session.process_proposals(
    ProposalsOperationType::APPEND,
    proposals,
    Some(recognized_user_ids),
  )
}

fn revoke(
  session: &mut DaveSession,
  proposals: &[u8],
) -> Result<Option<CommitWelcome>, ProcessProposalsError> {
  session.process_proposals(
    ProposalsOperationType::REVOKE,
    &revoke_payload(proposals),
    None,
  )
}

fn propose_add_for(
  external_sender: &TestExternalSender,
  epoch: u64,
  joiner_user_id: u64,
) -> Vec<u8> {
  let mut joiner = init_and_set_external_sender(joiner_user_id, external_sender, TEST_GROUP_ID);
  external_sender.propose_add(epoch, &joiner.create_key_package().unwrap())
}

/// Creates user a in an established group with user b
fn established_session(external_sender: &TestExternalSender) -> DaveSession {
  let mut a = init_and_set_external_sender(USER_A, external_sender, TEST_GROUP_ID);
  let mut b = init_and_set_external_sender(USER_B, external_sender, TEST_GROUP_ID);
  establish_group(external_sender, &mut a, &mut b);
  a
}

/// Processes a commit, expecting the group to have exactly these users afterwards
fn expect_commit(session: &mut DaveSession, commit: &[u8], expected_user_ids: &[u64]) {
  assert!(session.process_commit(commit, None).unwrap());
  let user_ids: HashSet<u64> = session.get_user_ids().unwrap().into_iter().collect();
  assert_eq!(user_ids, expected_user_ids.iter().copied().collect());
}

const EVERYONE: &[u64] = &[USER_A, USER_B, USER_C, USER_D, USER_E, USER_F];

/// libdave: [`MlsSessionTests.SessionRequeuedProposalIsRemovedBySingleRevoke`](https://github.com/discord/libdave/blob/b5463c4/cpp/test/mls_session_tests.cpp#L716)
#[test]
fn requeued_proposal_is_removed_by_single_revoke() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = init_and_set_external_sender(USER_A, &external_sender, TEST_GROUP_ID);

  let propose_add_c = propose_add_for(&external_sender, 0, USER_C);
  prepare_commit(
    &mut a,
    &propose_add_for(&external_sender, 0, USER_B),
    EVERYONE,
  );
  prepare_commit(&mut a, &propose_add_c, EVERYONE);
  assert!(matches!(
    append(&mut a, &propose_add_c, EVERYONE),
    Err(ProcessProposalsError::DuplicateProposal)
  ));

  let commit = revoke(&mut a, &propose_add_c).unwrap().unwrap().commit;
  expect_commit(&mut a, &commit, &[USER_A, USER_B]);
}

/// libdave: [`MlsSessionTests.SessionDuplicateAddIsRefused`](https://github.com/discord/libdave/blob/b5463c4/cpp/test/mls_session_tests.cpp#L863)
#[test]
fn duplicate_proposal_is_refused() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = established_session(&external_sender);

  let propose_add_c = propose_add_for(&external_sender, 1, USER_C);
  let propose_add_d = propose_add_for(&external_sender, 1, USER_D);
  let propose_add_e = propose_add_for(&external_sender, 1, USER_E);
  prepare_commit(&mut a, &propose_add_c, EVERYONE);

  for batch in [
    propose_add_c.clone(),
    combine_proposals(&[&propose_add_d, &propose_add_c]),
    combine_proposals(&[&propose_add_d, &propose_add_e, &propose_add_d]),
  ] {
    assert!(matches!(
      append(&mut a, &batch, EVERYONE),
      Err(ProcessProposalsError::DuplicateProposal)
    ));
    assert_eq!(a.group().unwrap().pending_proposals().count(), 1);
  }

  let commit = prepare_commit(&mut a, &combine_proposals(&[]), EVERYONE);
  expect_commit(&mut a, &commit, &[USER_A, USER_B, USER_C]);
}

/// Unlike adds, repeated removals of a member don't make the roster invalid
#[test]
fn duplicate_remove_is_refused() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = established_session(&external_sender);

  let propose_remove_b = external_sender.propose_remove(1, LeafNodeIndex::new(1));
  let commit = prepare_commit(&mut a, &propose_remove_b, EVERYONE);
  assert!(matches!(
    append(&mut a, &propose_remove_b, EVERYONE),
    Err(ProcessProposalsError::DuplicateProposal)
  ));

  // the commit from before the duplicate can still be used
  expect_commit(&mut a, &commit, &[USER_A]);
}

/// libdave: [`MlsSessionTests.SessionFailedProposalBatchIsNotQueued`](https://github.com/discord/libdave/blob/b5463c4/cpp/test/mls_session_tests.cpp#L744)
#[test]
fn failed_proposal_batch_is_not_queued() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = init_and_set_external_sender(USER_A, &external_sender, TEST_GROUP_ID);
  let recognized = [USER_A, USER_B, USER_D];

  // the add of c fails after the add of b has been handled
  let batch = combine_proposals(&[
    &propose_add_for(&external_sender, 0, USER_B),
    &propose_add_for(&external_sender, 0, USER_C),
  ]);
  assert!(matches!(
    append(&mut a, &batch, &recognized),
    Err(ProcessProposalsError::UnexpectedUser(USER_C))
  ));

  let propose_add_d = propose_add_for(&external_sender, 0, USER_D);
  let commit = prepare_commit(&mut a, &propose_add_d, &recognized);
  expect_commit(&mut a, &commit, &[USER_A, USER_D]);
}

/// libdave: [`MlsSessionTests.SessionFailedAppendLeavesProposalStateUntouched`](https://github.com/discord/libdave/blob/b5463c4/cpp/test/mls_session_tests.cpp#L774)
#[test]
fn failed_append_leaves_proposal_state_untouched() {
  for select_earlier_commit in [true, false] {
    let external_sender = TestExternalSender::new(TEST_GROUP_ID);
    let mut a = established_session(&external_sender);
    let recognized = [USER_A, USER_B, USER_C, USER_D, USER_E];

    let propose_add_d = propose_add_for(&external_sender, 1, USER_D);
    let earlier_commit = prepare_commit(&mut a, &propose_add_d, &recognized);

    let batch = combine_proposals(&[
      &propose_add_for(&external_sender, 1, USER_E),
      &propose_add_for(&external_sender, 1, USER_F),
    ]);
    assert!(matches!(
      append(&mut a, &batch, &recognized),
      Err(ProcessProposalsError::UnexpectedUser(USER_F))
    ));

    if select_earlier_commit {
      expect_commit(&mut a, &earlier_commit, &[USER_A, USER_B, USER_D]);
    } else {
      let propose_add_c = propose_add_for(&external_sender, 1, USER_C);
      let commit = prepare_commit(&mut a, &propose_add_c, &recognized);
      expect_commit(&mut a, &commit, &[USER_A, USER_B, USER_C, USER_D]);
    }
  }
}

/// A failure to commit happens after the proposals were stored, so the group has to be restored
#[test]
fn failed_commit_leaves_proposal_state_untouched() {
  for select_earlier_commit in [true, false] {
    let external_sender = TestExternalSender::new(TEST_GROUP_ID);
    let mut a = established_session(&external_sender);

    // removing a member gives the commit an update path
    let propose_remove_b = external_sender.propose_remove(1, LeafNodeIndex::new(1));
    let earlier_commit = prepare_commit(&mut a, &propose_remove_b, EVERYONE);
    let status = a.status();

    // a can't commit to its own removal
    let batch = combine_proposals(&[
      &propose_add_for(&external_sender, 1, USER_C),
      &external_sender.propose_remove(1, a.own_leaf_index().unwrap()),
    ]);
    assert!(matches!(
      append(&mut a, &batch, EVERYONE),
      Err(ProcessProposalsError::CommitToPendingProposalsFailed(_))
    ));
    assert_eq!(a.group().unwrap().pending_proposals().count(), 1);
    assert_eq!(a.status(), status);

    if select_earlier_commit {
      expect_commit(&mut a, &earlier_commit, &[USER_A]);
    } else {
      let propose_add_d = propose_add_for(&external_sender, 1, USER_D);
      let commit = prepare_commit(&mut a, &propose_add_d, EVERYONE);
      expect_commit(&mut a, &commit, &[USER_A, USER_D]);
    }
  }
}

/// libdave: [`MlsSessionTests.SessionRevokeOfUnknownRefIsRefused`](https://github.com/discord/libdave/blob/b5463c4/cpp/test/mls_session_tests.cpp#L812)
#[test]
fn revoke_of_unknown_ref_is_refused() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = established_session(&external_sender);

  let propose_add_d = propose_add_for(&external_sender, 1, USER_D);
  let propose_add_f = propose_add_for(&external_sender, 1, USER_F);
  prepare_commit(&mut a, &propose_add_d, EVERYONE);

  for revoked in [
    combine_proposals(&[&propose_add_d, &propose_add_f]),
    combine_proposals(&[&propose_add_d, &propose_add_d]),
  ] {
    assert!(matches!(
      revoke(&mut a, &revoked),
      Err(ProcessProposalsError::RemovingPendingProposalFailed(
        RemoveProposalError::ProposalNotFound
      ))
    ));
  }

  let commit = prepare_commit(&mut a, &combine_proposals(&[]), EVERYONE);
  expect_commit(&mut a, &commit, &[USER_A, USER_B, USER_D]);
}

/// libdave: [`MlsSessionTests.SessionEmptyQueueDoesNotCommit`](https://github.com/discord/libdave/blob/b5463c4/cpp/test/mls_session_tests.cpp#L841)
#[test]
fn empty_queue_does_not_commit() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = established_session(&external_sender);

  let propose_add_c = propose_add_for(&external_sender, 1, USER_C);
  let revoked_commit = prepare_commit(&mut a, &propose_add_c, EVERYONE);

  assert!(revoke(&mut a, &propose_add_c).unwrap().is_none());
  assert!(
    append(&mut a, &combine_proposals(&[]), EVERYONE)
      .unwrap()
      .is_none()
  );
  assert!(matches!(
    a.process_commit(&revoked_commit, None),
    Err(ProcessCommitError::NoQueuedProposals)
  ));

  let commit = prepare_commit(&mut a, &propose_add_c, EVERYONE);
  expect_commit(&mut a, &commit, &[USER_A, USER_B, USER_C]);
}

/// libdave: [`MlsSessionTests.SessionAppendWithStaleQueuedAddIsRefused`](https://github.com/discord/libdave/blob/b5463c4/cpp/test/mls_session_tests.cpp#L896)
#[test]
fn append_with_stale_queued_add_is_refused() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = established_session(&external_sender);
  let without_c = [USER_A, USER_B, USER_D];

  let propose_add_c = propose_add_for(&external_sender, 1, USER_C);
  prepare_commit(&mut a, &propose_add_c, EVERYONE);

  // c is no longer recognized
  let propose_add_d = propose_add_for(&external_sender, 1, USER_D);
  assert!(matches!(
    append(&mut a, &propose_add_d, &without_c),
    Err(ProcessProposalsError::UnexpectedUser(USER_C))
  ));

  assert!(revoke(&mut a, &propose_add_c).unwrap().is_none());
  let commit = prepare_commit(&mut a, &propose_add_d, &without_c);
  expect_commit(&mut a, &commit, &[USER_A, USER_B, USER_D]);
}

/// libdave: [`MlsSessionTests.SessionEmptyAppendRecommitsQueuedProposals`](https://github.com/discord/libdave/blob/b5463c4/cpp/test/mls_session_tests.cpp#L925)
#[test]
fn empty_append_recommits_queued_proposals() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = established_session(&external_sender);

  let batch = combine_proposals(&[
    &propose_add_for(&external_sender, 1, USER_C),
    &propose_add_for(&external_sender, 1, USER_D),
  ]);
  prepare_commit(&mut a, &batch, EVERYONE);

  let recommit = prepare_commit(&mut a, &combine_proposals(&[]), EVERYONE);
  expect_commit(&mut a, &recommit, &[USER_A, USER_B, USER_C, USER_D]);
}

/// libdave: [`MlsSessionTests.SessionEmptyAppendWithStaleQueuedAddKeepsQueue`](https://github.com/discord/libdave/blob/b5463c4/cpp/test/mls_session_tests.cpp#L972)
#[test]
fn empty_append_with_stale_queued_add_keeps_queue() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = established_session(&external_sender);

  let propose_add_c = propose_add_for(&external_sender, 1, USER_C);
  let batch = combine_proposals(&[
    &propose_add_c,
    &propose_add_for(&external_sender, 1, USER_D),
  ]);
  prepare_commit(&mut a, &batch, EVERYONE);

  assert!(matches!(
    append(&mut a, &combine_proposals(&[]), &[USER_A, USER_B, USER_D]),
    Err(ProcessProposalsError::UnexpectedUser(USER_C))
  ));

  let commit = revoke(&mut a, &propose_add_c).unwrap().unwrap().commit;
  expect_commit(&mut a, &commit, &[USER_A, USER_B, USER_D]);
}

/// libdave: [`MlsSessionTests.SessionProposalsDoNotCommitStaleQueuedAdd`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/mls_session_tests.cpp#L662)
#[test]
fn proposals_do_not_commit_stale_queued_add() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = init_and_set_external_sender(USER_A, &external_sender, TEST_GROUP_ID);

  let propose_add_c = propose_add_for(&external_sender, 0, USER_C);
  prepare_commit(&mut a, &propose_add_c, EVERYONE);

  // c disconnects before an unrelated add arrives
  // libdave: "Unexpected user ID in add proposal"
  let propose_add_b = propose_add_for(&external_sender, 0, USER_B);
  assert!(matches!(
    append(&mut a, &propose_add_b, &[USER_A, USER_B]),
    Err(ProcessProposalsError::UnexpectedUser(USER_C))
  ));

  // once the voice gateway revokes c's add, b's add can be queued and committed
  assert!(revoke(&mut a, &propose_add_c).unwrap().is_none());
  let commit = prepare_commit(&mut a, &propose_add_b, &[USER_A, USER_B]);
  expect_commit(&mut a, &commit, &[USER_A, USER_B]);
}

/// libdave: [`MlsSessionTests.SessionRevokeDoesNotCommitStaleQueuedAdd`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/mls_session_tests.cpp#L694)
#[test]
fn revoke_does_not_commit_stale_queued_add() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = init_and_set_external_sender(USER_A, &external_sender, TEST_GROUP_ID);

  let propose_add_b = propose_add_for(&external_sender, 0, USER_B);
  let propose_add_c = propose_add_for(&external_sender, 0, USER_C);
  prepare_commit(&mut a, &propose_add_c, EVERYONE);
  prepare_commit(&mut a, &propose_add_b, EVERYONE);

  // rebuilding after the revoke must not commit c's add now that c has disconnected
  // libdave: "Unexpected user ID in add proposal"
  assert!(matches!(
    a.process_proposals(
      ProposalsOperationType::REVOKE,
      &revoke_payload(&propose_add_b),
      Some(&[USER_A, USER_B]),
    ),
    Err(ProcessProposalsError::UnexpectedUser(USER_C))
  ));
}

/// libdave: [`MlsSessionTests.SessionCommitSupersededByEmptyAppendIsRetained`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/mls_session_tests.cpp#L952)
#[test]
fn commit_superseded_by_empty_append_is_retained() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = established_session(&external_sender);

  let propose_add_c = propose_add_for(&external_sender, 1, USER_C);
  let first_commit = prepare_commit(&mut a, &propose_add_c, EVERYONE);
  prepare_commit(&mut a, &empty_append(), EVERYONE);

  expect_commit(&mut a, &first_commit, &[USER_A, USER_B, USER_C]);
}

/// libdave: [`MlsSessionTests.SessionOwnCommitRejectedAfterDuplicateAndPartialRevoke`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/mls_session_tests.cpp#L999)
#[test]
fn own_commit_rejected_after_duplicate_and_partial_revoke() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let mut a = established_session(&external_sender);

  let propose_add_x = propose_add_for(&external_sender, 1, USER_C);
  prepare_commit(&mut a, &propose_add_x, EVERYONE);
  let propose_add_y = propose_add_for(&external_sender, 1, USER_D);
  let commit_xy = prepare_commit(&mut a, &propose_add_y, EVERYONE);

  // neither the duplicate add nor the revoke of a proposal that is not queued is applied
  assert!(append(&mut a, &propose_add_y, EVERYONE).is_err());
  let propose_add_z = propose_add_for(&external_sender, 1, USER_E);
  assert!(
    revoke(
      &mut a,
      &combine_proposals(&[&propose_add_x, &propose_add_z])
    )
    .is_err()
  );

  // x disconnects, so the commit that is still pending can no longer add it
  assert!(matches!(
    a.process_commit(&commit_xy, Some(&[USER_A, USER_B, USER_D])),
    Err(ProcessCommitError::UnexpectedUser(USER_C))
  ));
  assert!(!a.get_user_ids().unwrap().contains(&USER_C));
}

/// libdave: [`MlsSessionTests.SessionCommitRemovingDisconnectedUserIsAccepted`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/mls_session_tests.cpp#L1086)
#[test]
fn commit_removing_disconnected_user_is_accepted() {
  let external_sender = TestExternalSender::new(TEST_GROUP_ID);
  let (mut a, mut b) = established_group_of_three(&external_sender);

  // c disconnects and the voice gateway proposes its removal; a commit with a remove carries an
  // update path that rewrites the committer's leaf
  let propose_remove_c = external_sender.propose_remove(2, LeafNodeIndex::new(2));
  prepare_commit(&mut a, &propose_remove_c, &[USER_A, USER_B]);
  let remove_commit_welcome = append(&mut b, &propose_remove_c, &[USER_A, USER_B])
    .unwrap()
    .expect("a commit should be produced");
  assert!(remove_commit_welcome.welcome.is_none());

  for session in [&mut a, &mut b] {
    assert!(
      session
        .process_commit(&remove_commit_welcome.commit, Some(&[USER_A, USER_B]))
        .unwrap()
    );
    let user_ids: HashSet<u64> = session.get_user_ids().unwrap().into_iter().collect();
    assert_eq!(user_ids, HashSet::from([USER_A, USER_B]));
  }
  assert_eq!(
    a.get_epoch_authenticator().unwrap().as_slice(),
    b.get_epoch_authenticator().unwrap().as_slice()
  );
}
