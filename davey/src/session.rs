#[cfg(feature = "napi")]
use napi_derive::napi;
use num_derive::FromPrimitive;
use openmls::{
  group::{ProcessMessageError, *},
  prelude::{hash_ref::ProposalRef, tls_codec::Serialize, *},
  schedule::EpochAuthenticator,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::storage::StorageProvider;
#[cfg(feature = "pyo3")]
use pyo3::prelude::*;
use std::{
  borrow::Cow,
  collections::{HashMap, HashSet},
  fmt::Debug,
  num::NonZeroU16,
  sync::{PoisonError, RwLockWriteGuard},
};
use tracing::{debug, trace, warn};
use zeroize::Zeroize;

use crate::{
  errors::*, generate_key_fingerprint, pairwise_fingerprints_internal,
  signing_key_pair::SigningKeyPair,
};

use super::{
  cryptor::{
    AES_GCM_128_KEY_BYTES, Codec, MediaType, OPUS_SILENCE_PACKET,
    decryptor::{DecryptionStats, Decryptor},
    encryptor::{EncryptionStats, Encryptor},
    hash_ratchet::HashRatchet,
  },
  generate_displayable_code_internal,
};

const USER_MEDIA_KEY_BASE_LABEL: &str = "Discord Secure Frames v0";

/// Gets the [`Ciphersuite`] for a dave protocol version.
fn dave_protocol_version_to_ciphersuite(
  protocol_version: NonZeroU16,
) -> Result<Ciphersuite, UnsupportedProtocolVersion> {
  match protocol_version.get() {
    1 => Ok(Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256),
    _ => Err(UnsupportedProtocolVersion(protocol_version)),
  }
}

/// Gets the [`Capabilities`] for a [`DAVEProtocolVersion`].
fn dave_protocol_version_to_capabilities(
  protocol_version: NonZeroU16,
) -> Result<Capabilities, UnsupportedProtocolVersion> {
  match protocol_version.get() {
    1 => Ok(
      Capabilities::builder()
        .versions(vec![ProtocolVersion::Mls10])
        .ciphersuites(vec![dave_protocol_version_to_ciphersuite(
          protocol_version,
        )?])
        .extensions(vec![])
        .proposals(vec![])
        .credentials(vec![CredentialType::Basic])
        .build(),
    ),
    _ => Err(UnsupportedProtocolVersion(protocol_version)),
  }
}

/// The maximum supported version of the DAVE protocol.
#[cfg_attr(feature = "napi", napi)]
pub const DAVE_PROTOCOL_VERSION: u16 = 1;

/// The operation type of the proposals payload.
/// @see https://daveprotocol.com/#dave_mls_proposals-27
#[cfg_attr(feature = "napi", napi)]
#[cfg_attr(
  feature = "pyo3",
  pyclass(eq, eq_int, rename_all = "snake_case", from_py_object)
)]
#[derive(Clone, Copy, Debug, FromPrimitive, PartialEq, Eq)]
pub enum ProposalsOperationType {
  APPEND = 0,
  REVOKE = 1,
}

/// The status of the DAVE session.
#[cfg_attr(feature = "napi", napi)]
#[cfg_attr(
  feature = "pyo3",
  pyclass(eq, eq_int, rename_all = "snake_case", from_py_object)
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(non_camel_case_types)]
pub enum SessionStatus {
  INACTIVE = 0,
  PENDING = 1,
  AWAITING_RESPONSE = 2,
  ACTIVE = 3,
}

/// The number of commits a session keeps for an epoch, the same as libdave.
const MAX_RETAINED_OUTBOUND_COMMITS: usize = 16;

/// A commit this session created, with the group changes it stages.
struct OutboundCommit {
  bytes: Vec<u8>,
  staged_commit: StagedCommit,
}

/// Contains the commit and optional welcome for [dave_mls_commit_welcome (28)](https://daveprotocol.com/#dave_mls_commit_welcome-28).
pub struct CommitWelcome {
  pub commit: Vec<u8>,
  pub welcome: Option<Vec<u8>>,
}

pub struct DaveSession {
  protocol_version: NonZeroU16,
  provider: OpenMlsRustCrypto,
  ciphersuite: Ciphersuite,
  group_id: GroupId,
  signer: SignatureKeyPair,
  credential_with_key: CredentialWithKey,

  external_sender: Option<ExternalSender>,
  join_key_package_ref: Option<KeyPackageRef>,
  group: Option<MlsGroup>,
  pending_commit_bytes: Option<Vec<u8>>,
  /// The commits created in this epoch, as the voice gateway can select any of them.
  outbound_commits: std::collections::VecDeque<OutboundCommit>,
  status: SessionStatus,
  is_ready: bool,

  privacy_code: String,
  encryptor: Encryptor,
  decryptors: HashMap<u64, Decryptor>,
  /// Pending transition IDs mapped to their protocol version
  pending_transitions: HashMap<u16, u16>,
  passthrough_mode: bool,
}

impl DaveSession {
  /// Creates a DAVE session. If no key pair is passed, one will be generated automatically.
  pub fn new(
    protocol_version: NonZeroU16,
    user_id: u64,
    channel_id: u64,
    key_pair: Option<&SigningKeyPair>,
  ) -> Result<Self, InitError> {
    let (ciphersuite, group_id, signer, credential_with_key) =
      Self::common_init(protocol_version, user_id, channel_id, key_pair)?;

    Ok(DaveSession {
      protocol_version,
      ciphersuite,
      provider: OpenMlsRustCrypto::default(),
      group_id,
      signer,
      credential_with_key,
      external_sender: None,
      join_key_package_ref: None,
      group: None,
      pending_commit_bytes: None,
      outbound_commits: Default::default(),
      status: SessionStatus::INACTIVE,
      is_ready: false,
      privacy_code: String::new(),
      encryptor: Encryptor::new(),
      decryptors: HashMap::new(),
      pending_transitions: HashMap::new(),
      passthrough_mode: false,
    })
  }

  /// Resets and re-initializes the session.
  /// Encryption and decryption keys are kept until the next transition.
  pub fn reinit(
    &mut self,
    protocol_version: NonZeroU16,
    user_id: u64,
    channel_id: u64,
    key_pair: Option<&SigningKeyPair>,
  ) -> Result<(), ReinitError> {
    let same_identity = user_id == self.user_id() && channel_id == self.channel_id();
    self.reset()?;

    let (ciphersuite, group_id, signer, credential_with_key) =
      Self::common_init(protocol_version, user_id, channel_id, key_pair)?;

    self.protocol_version = protocol_version;
    self.ciphersuite = ciphersuite;
    self.group_id = group_id;
    self.signer = signer;
    self.credential_with_key = credential_with_key;
    self.privacy_code.clear();
    if !same_identity {
      self.encryptor = Encryptor::new();
      self.decryptors.clear();
      self.passthrough_mode = false;
      self.is_ready = false;
    }

    if self.external_sender.is_some() {
      self.create_pending_group()?;
    }

    Ok(())
  }

  fn common_init(
    protocol_version: NonZeroU16,
    user_id: u64,
    channel_id: u64,
    key_pair: Option<&SigningKeyPair>,
  ) -> Result<(Ciphersuite, GroupId, SignatureKeyPair, CredentialWithKey), InitError> {
    let ciphersuite = dave_protocol_version_to_ciphersuite(protocol_version)?;
    let credential = BasicCredential::new(user_id.to_be_bytes().into());
    let group_id = GroupId::from_slice(&channel_id.to_be_bytes());
    let signer = if let Some(key_pair) = key_pair {
      SignatureKeyPair::from_raw(
        ciphersuite.signature_algorithm(),
        key_pair.private.clone(),
        key_pair.public.clone(),
      )
    } else {
      SignatureKeyPair::new(ciphersuite.signature_algorithm())?
    };
    let credential_with_key = CredentialWithKey {
      credential: credential.into(),
      signature_key: signer.public().into(),
    };

    Ok((ciphersuite, group_id, signer, credential_with_key))
  }

  /// Resets the session by deleting the group and clearing the storage.
  /// Encryption and decryption keys are kept.
  /// If you want to re-initialize the session, use [Self::reinit].
  pub fn reset(&mut self) -> Result<(), ResetError> {
    debug!("Resetting MLS session");

    // Delete group, its stored state goes with the storage
    self.group = None;
    self.wipe_storage();

    self.join_key_package_ref = None;
    self.pending_commit_bytes = None;
    self.outbound_commits.clear();
    self.pending_transitions.clear();
    self.status = SessionStatus::INACTIVE;

    Ok(())
  }

  /// Clears the storage, wiping the stored group secrets from memory first.
  fn wipe_storage(&self) {
    wipe_values(&mut self.storage_values());
  }

  fn storage_values(&self) -> RwLockWriteGuard<'_, HashMap<Vec<u8>, Vec<u8>>> {
    self
      .provider
      .storage()
      .values
      .write()
      .unwrap_or_else(PoisonError::into_inner)
  }

  /// Restores the storage from a snapshot, and the group along with it.
  /// The snapshot is left with the replaced values.
  fn restore_group(&mut self, snapshot: &mut HashMap<Vec<u8>, Vec<u8>>) {
    std::mem::swap(&mut *self.storage_values(), snapshot);
    match MlsGroup::load(self.provider.storage(), &self.group_id) {
      Ok(Some(group)) => self.group = Some(group),
      result => warn!("Failed to restore group: {:?}", result.err()),
    }
  }

  /// The DAVE protocol version used for this session.
  pub fn protocol_version(&self) -> NonZeroU16 {
    self.protocol_version
  }

  /// The user ID for this session.
  pub fn user_id(&self) -> u64 {
    u64::from_be_bytes(
      self
        .credential_with_key
        .credential
        .serialized_content()
        .try_into()
        .expect("Failed to convert our user id"),
    )
  }

  /// The channel ID (group ID in MLS standards) for this session.
  pub fn channel_id(&self) -> u64 {
    u64::from_be_bytes(
      self
        .group_id
        .as_slice()
        .try_into()
        .expect("failed to convert channel id"),
    )
  }

  /// The group of this session.
  pub fn group(&self) -> Option<&MlsGroup> {
    self.group.as_ref()
  }

  /// The epoch for the current group.
  pub fn epoch(&self) -> Option<GroupEpoch> {
    self.group.as_ref().map(|group| group.epoch())
  }

  /// Your own leaf index for the current group.
  pub fn own_leaf_index(&self) -> Option<LeafNodeIndex> {
    self.group.as_ref().map(|group| group.own_leaf_index())
  }

  /// The ciphersuite being used in this session.
  pub fn ciphersuite(&self) -> Ciphersuite {
    self.ciphersuite
  }

  /// The status of this session.
  pub fn status(&self) -> SessionStatus {
    self.status
  }

  /// Whether this session is ready to encrypt/decrypt frames.
  pub fn is_ready(&self) -> bool {
    self.is_ready
  }

  /// Whether this session has a key to encrypt frames with.
  pub fn can_encrypt(&self) -> bool {
    self.is_ready && self.encryptor.has_key_ratchet()
  }

  /// Get the epoch authenticator of this session's group.
  pub fn get_epoch_authenticator(&self) -> Option<&EpochAuthenticator> {
    self.group.as_ref().map(|group| group.epoch_authenticator())
  }

  /// Get the voice privacy code of this session's group.
  /// A new privacy code is created and cached each time a new transition is executed.
  /// See [Displayable Codes](https://daveprotocol.com/#displayable-codes)
  pub fn voice_privacy_code(&self) -> Option<&str> {
    (!self.privacy_code.is_empty()).then_some(&self.privacy_code)
  }

  /// Set the external sender this session will recieve from.
  /// Setting the external sender the session already has keeps its pending group.
  /// See [dave_mls_external_sender_package (25)](https://daveprotocol.com/#dave_mls_external_sender_package-25).
  pub fn set_external_sender(
    &mut self,
    external_sender_data: &[u8],
  ) -> Result<(), SetExternalSenderError> {
    if self.has_established_group() {
      return Err(SetExternalSenderError::AlreadyInGroup);
    }

    let external_sender = ExternalSender::tls_deserialize_exact_bytes(external_sender_data)?;

    // The voice gateway can send the same external sender again, which must not discard the
    // proposals and the commit of the pending group
    if self.group.is_some() && self.external_sender.as_ref() == Some(&external_sender) {
      debug!("External sender unchanged, keeping pending group.");
      return Ok(());
    }

    // Delete group to avoid clashing
    if let Some(mut group) = self.group.take() {
      group.delete(self.provider.storage())?;
    }
    self.pending_commit_bytes = None;
    self.outbound_commits.clear();

    self.external_sender = Some(external_sender);
    debug!("External sender set.");

    self.create_pending_group()?;

    Ok(())
  }

  /// Create, store, and return the serialized key package.
  /// Key packages are not meant to be reused, and will be recreated on each call of this function.
  /// See [dave_mls_key_package (26)](https://daveprotocol.com/#dave_mls_key_package-26)
  pub fn create_key_package(&mut self) -> Result<Vec<u8>, CreateKeyPackageError> {
    // Set lifetime to max time span: https://daveprotocol.com/#validation
    let lifetime = {
      const MAX_TIMESPAN_LIFETIME: [u8; 0x10] = [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // not_before
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // not_after
      ];
      Lifetime::tls_deserialize_exact_bytes(&MAX_TIMESPAN_LIFETIME)
        .expect("failed to deserialize statically defined lifetime")
    };

    // This key package is stored in the provider for later
    let key_package = KeyPackage::builder()
      .key_package_extensions(Extensions::empty())
      .leaf_node_capabilities(dave_protocol_version_to_capabilities(self.protocol_version).unwrap())
      .key_package_lifetime(lifetime)
      .build(
        self.ciphersuite,
        &self.provider,
        &self.signer,
        self.credential_with_key.clone(),
      )?;

    // Only the latest key package can be used to join, so delete the previous one
    if let Some(old_ref) = self.join_key_package_ref.take() {
      self
        .provider
        .storage()
        .delete_key_package(&old_ref)
        .map_err(|_| KeyPackageNewError::StorageError)?;
    }
    self.join_key_package_ref = Some(
      key_package
        .key_package()
        .hash_ref(self.provider.crypto())
        .map_err(KeyPackageNewError::LibraryError)?,
    );

    let buffer = key_package
      .key_package()
      .tls_serialize_detached()
      .expect("failed to serialize key package");

    debug!("Created key package for channel {}", self.channel_id());

    Ok(buffer)
  }

  fn create_pending_group(&mut self) -> Result<(), PendingGroupError> {
    let Some(external_sender) = &self.external_sender else {
      return Err(PendingGroupError::NoExternalSender);
    };

    let mls_group_create_config = MlsGroupCreateConfig::builder()
      .with_group_context_extensions(Extensions::single(Extension::ExternalSenders(vec![
        external_sender.clone(),
      ]))?)
      .ciphersuite(self.ciphersuite)
      .capabilities(dave_protocol_version_to_capabilities(self.protocol_version).unwrap())
      .use_ratchet_tree_extension(true)
      .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
      .build();

    let group = MlsGroup::new_with_group_id(
      &self.provider,
      &self.signer,
      &mls_group_create_config,
      self.group_id.clone(),
      self.credential_with_key.clone(),
    )?;

    self.group = Some(group);
    self.status = SessionStatus::PENDING;

    debug!("Created pending group for channel {}", self.channel_id());

    Ok(())
  }

  /// Process proposals from [dave_mls_proposals (27)](https://daveprotocol.com/#dave_mls_proposals-27).
  /// If the user wants to validate that all users in proposals are expected to be in the group, pass them in `expected_user_ids`.
  /// This includes users in proposals that were queued by earlier calls.
  /// The proposals are applied completely or not at all, an error leaves the queued proposals and pending commit untouched.
  /// If a [CommitWelcome] is returned, the user should send a [dave_mls_commit_welcome (28)](https://daveprotocol.com/#dave_mls_commit_welcome-28) to the gateway.
  pub fn process_proposals(
    &mut self,
    operation_type: ProposalsOperationType,
    proposals: &[u8],
    expected_user_ids: Option<&[u64]>,
  ) -> Result<Option<CommitWelcome>, ProcessProposalsError> {
    let Some(group) = &mut self.group else {
      return Err(ProcessProposalsError::NoGroup);
    };

    // Work on a copy of the queue, so a refused message leaves the group untouched
    let mut next_queue: Vec<QueuedProposal> = group.pending_proposals().cloned().collect();
    let mut appended: Vec<QueuedProposal> = Vec::new();
    let mut revoked: Vec<ProposalRef> = Vec::new();

    debug!("Processing proposals, optype {:?}", operation_type);

    let proposals: Vec<u8> = VLBytes::tls_deserialize_exact_bytes(proposals)
      .map_err(ProcessProposalsError::DeserializeProposalFailed)?
      .into();

    if operation_type == ProposalsOperationType::APPEND {
      let mut remaining_bytes: &[u8] = &proposals;
      while !remaining_bytes.is_empty() {
        let (mls_message, leftover) = MlsMessageIn::tls_deserialize_bytes(remaining_bytes)
          .map_err(ProcessProposalsError::DeserializeMessageFailed)?;
        remaining_bytes = leftover;

        let protocol_message = mls_message
          .try_into_protocol_message()
          .map_err(ProcessProposalsError::MessageNotPrivateOrPublic)?;

        let ProtocolMessage::PublicMessage(public_message) = &protocol_message else {
          return Err(ProcessProposalsError::UnexpectedWireFormat);
        };

        if public_message.epoch() != group.epoch() {
          return Err(ProcessProposalsError::EpochMismatch);
        }

        if public_message.content_type() != ContentType::Proposal {
          return Err(ProcessProposalsError::UnexpectedContentType);
        }

        if !matches!(public_message.sender(), Sender::External(_)) {
          return Err(ProcessProposalsError::UnexpectedSenderType);
        }

        let processed_message = group.process_message(&self.provider, protocol_message)?;

        match processed_message.into_content() {
          ProcessedMessageContent::ProposalMessage(proposal) => {
            if !matches!(proposal.proposal(), Proposal::Add(_) | Proposal::Remove(_)) {
              return Err(ProcessProposalsError::UnexpectedProposalType);
            }

            // A second copy would stay queued after the proposal is revoked
            if next_queue
              .iter()
              .any(|queued| queued.proposal_reference_ref() == proposal.proposal_reference_ref())
            {
              return Err(ProcessProposalsError::DuplicateProposal);
            }

            if let Proposal::Add(add_proposal) = proposal.proposal() {
              let incoming_user_id = added_user_id(add_proposal)?;
              debug!("Queueing add proposal for user {incoming_user_id}");
            } else if let Proposal::Remove(remove_proposal) = proposal.proposal() {
              let leaf_index = remove_proposal.removed();
              let member = group.member(leaf_index);
              let outgoing_user_id = {
                if let Some(member) = member {
                  u64::from_be_bytes(
                    member
                      .serialized_content()
                      .try_into()
                      .unwrap_or([0, 0, 0, 0, 0, 0, 0, 0]),
                  )
                } else {
                  0u64
                }
              };
              debug!(
                "Queueing remove proposal for user {outgoing_user_id} (leaf index: {leaf_index})",
              );
            }

            next_queue.push((*proposal).clone());
            appended.push(*proposal);
          }
          _ => return Err(ProcessProposalsError::MessageNotProposal),
        }
      }
    } else {
      let mut remaining_bytes: &[u8] = &proposals;
      while !remaining_bytes.is_empty() {
        let (proposal_ref, leftover) = ProposalRef::tls_deserialize_bytes(remaining_bytes)
          .map_err(ProcessProposalsError::DeserializeProposalRefFailed)?;
        remaining_bytes = leftover;

        debug!("Removing pending proposal {:?}", proposal_ref);
        let Some(index) = next_queue
          .iter()
          .position(|queued| queued.proposal_reference_ref() == &proposal_ref)
        else {
          return Err(RemoveProposalError::ProposalNotFound.into());
        };
        next_queue.remove(index);
        revoked.push(proposal_ref);
      }
    }

    if let Some(ids) = expected_user_ids {
      for queued_proposal in &next_queue {
        if let Proposal::Add(add_proposal) = queued_proposal.proposal() {
          let user_id = added_user_id(add_proposal)?;
          if !ids.contains(&user_id) {
            return Err(ProcessProposalsError::UnexpectedUser(user_id));
          }
        }
      }
    }

    validate_projected_roster(group, next_queue.iter(), None)?;

    let mut snapshot = self.storage_values().clone();
    let result = self.apply_proposals(appended, &revoked);
    if result.is_err() {
      self.restore_group(&mut snapshot);
    }
    wipe_values(&mut snapshot);

    result
  }

  /// Updates the queued proposals of the group and commits to them if there are any.
  /// The group can be left partially updated on an error.
  fn apply_proposals(
    &mut self,
    appended: Vec<QueuedProposal>,
    revoked: &[ProposalRef],
  ) -> Result<Option<CommitWelcome>, ProcessProposalsError> {
    let Some(group) = &mut self.group else {
      return Err(ProcessProposalsError::NoGroup);
    };

    for proposal in appended {
      group
        .store_pending_proposal(self.provider.storage(), proposal)
        .map_err(ProcessProposalsError::StorePendingProposalFailed)?;
    }
    for proposal_ref in revoked {
      group.remove_pending_proposal(self.provider.storage(), proposal_ref)?;
    }

    // Revert to previous state if there arent any more pending proposals
    if group.pending_proposals().next().is_none() {
      debug!("No proposals left to commit, reverting to previous state");
      group
        .clear_pending_commit(self.provider.storage())
        .map_err(ProcessProposalsError::RemovingPendingCommitFailed)?;
      self.pending_commit_bytes = None;
      if self.status == SessionStatus::AWAITING_RESPONSE {
        self.status = {
          if group.epoch().as_u64() != 0 {
            SessionStatus::ACTIVE
          } else {
            SessionStatus::PENDING
          }
        }
      }
      return Ok(None);
    }

    if group.pending_commit().is_some() {
      warn!("A pending commit was already created! Removing...");
      group
        .clear_pending_commit(self.provider.storage())
        .map_err(ProcessProposalsError::RemovingPendingCommitFailed)?;
    }

    let (commit, welcome, _group_info) = group
      .commit_to_pending_proposals(&self.provider, &self.signer)
      .map_err(ProcessProposalsError::CommitToPendingProposalsFailed)?;

    self.status = SessionStatus::AWAITING_RESPONSE;

    let commit = commit
      .tls_serialize_detached()
      .expect("failed to serialize commit");
    self.pending_commit_bytes = Some(commit.clone());
    self.retain_outbound_commit(&commit);

    let welcome = welcome.map(|mls_message_out| {
      let MlsMessageBodyOut::Welcome(welcome) = mls_message_out.body() else {
        unreachable!("commit returned a non-welcome message as the welcome")
      };

      welcome
        .tls_serialize_detached()
        .expect("failed to serialize welcome")
    });

    Ok(Some(CommitWelcome { commit, welcome }))
  }

  /// Process a welcome message from [dave_mls_welcome (30)](https://daveprotocol.com/#dave_mls_welcome-30).
  /// If the user wants to validate that all users in the welcomed group are expected to be in the group, pass them in `recognized_user_ids`.
  /// Afterwards, prepare the transition with [Self::prepare_transition] to start using the new keys.
  /// Send a [dave_mls_invalid_commit_welcome (31)](https://daveprotocol.com/#dave_mls_invalid_commit_welcome-31) if the welcome couldn't be processed.
  pub fn process_welcome(
    &mut self,
    welcome: &[u8],
    recognized_user_ids: Option<&[u64]>,
  ) -> Result<(), ProcessWelcomeError> {
    // Our pending group is the only group at epoch 0, so any other group is already established
    if let Some(group) = &self.group
      && group.epoch().as_u64() != 0
    {
      return Err(ProcessWelcomeError::AlreadyInGroup);
    }

    let Some(external_sender) = &self.external_sender else {
      return Err(ProcessWelcomeError::NoExternalSender);
    };

    debug!("Processing welcome");

    let mls_group_config = MlsGroupJoinConfig::builder()
      .use_ratchet_tree_extension(true)
      .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
      .build();

    let welcome = Welcome::tls_deserialize_exact_bytes(welcome)?;

    let staged_join =
      StagedWelcome::build_from_welcome(&self.provider, &mls_group_config, welcome)?
        .replace_old_group()
        .build()?;

    if staged_join.group_context().group_id() != &self.group_id {
      return Err(ProcessWelcomeError::UnexpectedGroupId);
    }

    let external_senders = staged_join.group_context().extensions().external_senders();
    let Some(external_senders) = external_senders else {
      return Err(ProcessWelcomeError::ExpectedExternalSenderExtension);
    };

    let [join_external_sender] = external_senders.as_slice() else {
      return Err(ProcessWelcomeError::ExpectedOneExternalSender);
    };

    if join_external_sender != external_sender {
      return Err(ProcessWelcomeError::UnexpectedExternalSender);
    }

    validate_roster(staged_join.members().map(|member| member.credential))?;

    if let Some(ids) = recognized_user_ids {
      for member in staged_join.members() {
        let user_id = u64::from_be_bytes(
          member
            .credential
            .serialized_content()
            .try_into()
            .map_err(ProcessWelcomeError::CredentialContentConvertFailed)?,
        );

        if !ids.contains(&user_id) {
          return Err(ProcessWelcomeError::UnrecognizedUser(user_id));
        }
      }
    }

    if let Some(mut pending_group) = self.group.take() {
      pending_group
        .delete(self.provider.storage())
        .map_err(ProcessWelcomeError::DeletingPendingGroupFailed)?;
    }

    let group = staged_join.into_group(&self.provider)?;

    debug!(
      "Welcomed to group successfully, our leaf index is {:?}, our epoch is {:?}",
      group.own_leaf_index().u32(),
      group.epoch().as_u64()
    );
    self.group = Some(group);
    self.join_key_package_ref = None;
    self.pending_commit_bytes = None;
    self.outbound_commits.clear();
    self.status = SessionStatus::ACTIVE;

    Ok(())
  }

  /// Process a commit from [dave_mls_announce_commit_transition (29)](https://daveprotocol.com/#dave_mls_announce_commit_transition-29).
  /// If the user wants to validate that all users added by the commit are expected to be in the group, pass them in `recognized_user_ids`.
  /// This is checked again here as users can leave after their add proposal was queued.
  /// Afterwards, prepare the transition with [Self::prepare_transition] to start using the new keys.
  /// Send a [dave_mls_invalid_commit_welcome (31)](https://daveprotocol.com/#dave_mls_invalid_commit_welcome-31) if the commit couldn't be processed.
  ///
  /// Returns `true` if the transition should be prepared, or `false` if the commit was ignored.
  pub fn process_commit(
    &mut self,
    commit: &[u8],
    recognized_user_ids: Option<&[u64]>,
  ) -> Result<bool, ProcessCommitError> {
    let Some(group) = &mut self.group else {
      warn!("Ignoring commit without a group");
      return Ok(false);
    };

    if self.status == SessionStatus::PENDING {
      warn!("Ignoring commit for a pending group without queued proposals");
      return Ok(false);
    }

    if group.pending_proposals().next().is_none() {
      return Err(ProcessCommitError::NoQueuedProposals);
    }

    debug!("Processing commit");

    let mls_message = MlsMessageIn::tls_deserialize_exact_bytes(commit)
      .map_err(ProcessCommitError::DeserializeMessage)?;

    let protocol_message = mls_message
      .try_into_protocol_message()
      .map_err(ProcessCommitError::MessageNotPrivateOrPublic)?;

    let is_own_commit = self.pending_commit_bytes.as_deref() == Some(commit);
    // The voice gateway can select any commit we created in this epoch, not only the latest
    let earlier_commit_index = self
      .outbound_commits
      .iter()
      .position(|outbound_commit| !is_own_commit && outbound_commit.bytes == commit);
    if group.epoch().as_u64() == 0 && !is_own_commit && earlier_commit_index.is_none() {
      return Err(ProcessCommitError::CommitBeforeWelcome);
    }

    if protocol_message.group_id().as_slice() != self.group_id.as_slice() {
      return Err(ProcessCommitError::MessageForDifferentGroup);
    }

    let ProtocolMessage::PublicMessage(public_message) = &protocol_message else {
      return Err(ProcessCommitError::UnexpectedWireFormat);
    };

    if public_message.epoch() != group.epoch() {
      return Err(ProcessCommitError::EpochMismatch);
    }

    if public_message.content_type() != ContentType::Commit {
      return Err(ProcessCommitError::UnexpectedContentType);
    }

    let Sender::Member(committer) = *public_message.sender() else {
      return Err(ProcessCommitError::UnexpectedSenderType);
    };

    let is_own_leaf = committer == group.own_leaf_index();
    let own_commit_error = || match &self.pending_commit_bytes {
      Some(_) => ProcessCommitError::OwnCommitMismatch,
      None => ProcessCommitError::NoPendingCommit,
    };

    if let Some(index) = earlier_commit_index {
      // Proposals can be queued and revoked after a commit is created, in which case the commit
      // is as invalid for us as it is for the other members
      let staged_commit = &self.outbound_commits[index].staged_commit;
      if !covers_queued_proposals(group, staged_commit) {
        return Err(ProcessCommitError::OwnCommitMismatch);
      }
      validate_staged_commit(group, staged_commit, group.own_leaf_index())?;
      validate_added_users(staged_commit, recognized_user_ids)?;

      debug!("Found an earlier own commit, merging its staged commit instead.");
      let Some(outbound_commit) = self.outbound_commits.remove(index) else {
        return Err(ProcessCommitError::NoPendingCommit);
      };
      group.merge_staged_commit(&self.provider, outbound_commit.staged_commit)?;
      self.pending_commit_bytes = None;
      self.outbound_commits.clear();
      self.status = SessionStatus::ACTIVE;

      return Ok(true);
    }

    match group.process_message(&self.provider, protocol_message) {
      Ok(message) => match message.into_content() {
        // This is our own commit, so merge our pending commit instead.
        ProcessedMessageContent::OwnPendingCommit if is_own_commit => {
          debug!("Found own commit, merging pending commit instead.");
          let Some(staged_commit) = group.pending_commit() else {
            return Err(ProcessCommitError::NoPendingCommit);
          };
          validate_staged_commit(group, staged_commit, group.own_leaf_index())?;
          validate_added_users(staged_commit, recognized_user_ids)?;
          group.merge_pending_commit(&self.provider)?;
        }
        // openmls stages our own commits when they have no update path, even if they aren't pending.
        _ if is_own_leaf => return Err(own_commit_error()),
        ProcessedMessageContent::StagedCommitMessage(staged_commit) => {
          validate_staged_commit(group, &staged_commit, committer)?;
          validate_added_users(&staged_commit, recognized_user_ids)?;
          group.merge_staged_commit(&self.provider, *staged_commit)?;
        }
        _ => return Err(ProcessCommitError::ProcessedMessageNotStagedCommit),
      },
      Err(ProcessMessageError::InvalidCommit(_)) if is_own_leaf => return Err(own_commit_error()),
      Err(error) => return Err(ProcessCommitError::ProcessingMessageFailed(error)),
    }
    self.pending_commit_bytes = None;
    self.outbound_commits.clear();

    debug!(
      "Commit processed successfully, our leaf index is {:?}, our epoch is {:?}",
      group.own_leaf_index().u32(),
      group.epoch().as_u64()
    );
    self.status = SessionStatus::ACTIVE;

    Ok(true)
  }

  /// Prepare for a transition from [dave_protocol_prepare_transition (21)](https://daveprotocol.com/#dave_protocol_prepare_transition-21).
  /// This should be called after successfully processing a commit or welcome.
  pub fn prepare_transition(
    &mut self,
    transition_id: u16,
    protocol_version: u16,
  ) -> Result<(), TransitionError> {
    debug!("Preparing transition {transition_id} to protocol version {protocol_version}");

    if protocol_version == 0 {
      for decryptor in self.decryptors.values_mut() {
        decryptor.expire_key_ratchets();
      }
    } else if self.has_established_group() {
      self.update_ratchets()?;
    }

    if transition_id == 0 {
      self.apply_transition(protocol_version)?;
    } else {
      self
        .pending_transitions
        .insert(transition_id, protocol_version);
    }

    Ok(())
  }

  /// Execute a transition from [dave_protocol_execute_transition (22)](https://daveprotocol.com/#dave_protocol_execute_transition-22), switching the encryption key.
  /// Returns whether a prepared transition was executed.
  pub fn execute_transition(&mut self, transition_id: u16) -> Result<bool, TransitionError> {
    let Some(protocol_version) = self.pending_transitions.remove(&transition_id) else {
      debug!("No prepared transition to execute for {transition_id}");
      return Ok(false);
    };

    debug!("Executing transition {transition_id} to protocol version {protocol_version}");
    self.apply_transition(protocol_version)?;

    Ok(true)
  }

  fn apply_transition(&mut self, protocol_version: u16) -> Result<(), TransitionError> {
    if protocol_version == 0 {
      self.reset()?;
      self.encryptor.clear_key_ratchet();
      self.privacy_code.clear();
    } else if self.has_established_group() {
      let ratchet = self.get_key_ratchet(self.user_id())?;
      self.encryptor.set_key_ratchet(ratchet);
    } else {
      // Reinitialized with no group yet, so there is no key to encrypt with
      self.encryptor.clear_key_ratchet();
    }

    Ok(())
  }

  /// Keeps the pending commit of the group, so it can be merged even after it is replaced.
  fn retain_outbound_commit(&mut self, commit: &[u8]) {
    // openmls signs deterministically, so a commit of the same proposals without an update path
    // is the same commit
    if self
      .outbound_commits
      .iter()
      .any(|outbound_commit| outbound_commit.bytes == commit)
    {
      return;
    }

    // The pending commit cannot be cloned, so read back the copy openmls stored
    let group_state = self
      .provider
      .storage()
      .group_state::<MlsGroupState, GroupId>(&self.group_id);
    let Ok(Some(MlsGroupState::PendingCommit(pending_commit_state))) = group_state else {
      warn!("Failed to read the pending commit, it can only be processed while it is the latest");
      return;
    };

    if self.outbound_commits.len() >= MAX_RETAINED_OUTBOUND_COMMITS {
      self.outbound_commits.pop_front();
    }
    self.outbound_commits.push_back(OutboundCommit {
      bytes: commit.to_vec(),
      staged_commit: (*pending_commit_state).into(),
    });
  }

  /// Whether the session has a group past epoch 0, which is only for the pending group.
  fn has_established_group(&self) -> bool {
    self
      .group
      .as_ref()
      .is_some_and(|group| group.epoch().as_u64() != 0)
  }

  /// Get the verification code of another member of the group.
  /// This is the equivalent of `generateDisplayableCode(getPairwiseFingerprint(0, userId), 45, 5)`.
  /// See [Displayable Codes](https://daveprotocol.com/#displayable-codes) in the DAVE whitepaper.
  pub fn get_verification_code(&self, user_id: u64) -> Result<String, GetVerificationCodeError> {
    let fingerprints = self.get_key_fingerprint_pair(0, user_id)?;
    let output = pairwise_fingerprints_internal(fingerprints)?;
    let code = generate_displayable_code_internal(&output, 45, 5)?;
    Ok(code)
  }

  /// Create a pairwise fingerprint of you and another member.
  /// See [Verification Fingerprint](https://daveprotocol.com/#verification-fingerprint) in the DAVE whitepaper.
  pub fn get_pairwise_fingerprint(
    &self,
    version: u16,
    user_id: u64,
  ) -> Result<Vec<u8>, GetPairwiseFingerprintError> {
    let fingerprints = self.get_key_fingerprint_pair(version, user_id)?;
    let pairwise_fingerprint = pairwise_fingerprints_internal(fingerprints)?;

    Ok(pairwise_fingerprint)
  }

  /// Get a pair of key fingerprints, one local and one from a user.
  /// For internal use in creating pairwise fingerprints.
  pub fn get_key_fingerprint_pair(
    &self,
    version: u16,
    user_id: u64,
  ) -> Result<[Vec<u8>; 2], GetPairwiseFingerprintError> {
    if self.status == SessionStatus::PENDING {
      return Err(GetPairwiseFingerprintError::NoEstablishedGroup);
    }
    let Some(group) = &self.group else {
      return Err(GetPairwiseFingerprintError::NoEstablishedGroup);
    };

    let our_uid = self.user_id();
    let their_uid = user_id;

    let member = group.members().find(|member| {
      let uid = u64::from_be_bytes(
        member
          .credential
          .serialized_content()
          .try_into()
          .unwrap_or([0, 0, 0, 0, 0, 0, 0, 0]),
      );
      uid == their_uid
    });

    let Some(member) = member else {
      return Err(GetPairwiseFingerprintError::UserNotInGroup);
    };

    Ok([
      generate_key_fingerprint(version, self.signer.public(), our_uid)?,
      generate_key_fingerprint(version, &member.signature_key, their_uid)?,
    ])
  }

  /// Should only be called when the session has a group
  fn update_ratchets(&mut self) -> Result<(), UpdateRatchetsError> {
    let group = self
      .group
      .as_ref()
      .expect("update ratchets called without a group");
    debug!(
      "Updating MLS ratchets for {:?} users",
      group.members().count()
    );

    // Update decryptors
    for member in group.members() {
      let Ok(user_id_bytes) = TryInto::<[u8; 8]>::try_into(member.credential.serialized_content())
      else {
        warn!("Failed to get uid for member index {:?}", member.index);
        continue;
      };
      let uid = u64::from_be_bytes(user_id_bytes);

      // Exclude making a decryptor for ourselves
      if uid == self.user_id() {
        continue;
      }

      let ratchet = self.get_key_ratchet(uid)?;
      let passthrough_mode = self.passthrough_mode;
      let decryptor = self.decryptors.entry(uid).or_insert_with(|| {
        debug!("Creating decryptor for user {uid:?}");
        let mut decryptor = Decryptor::new();
        if passthrough_mode {
          decryptor.transition_to_passthrough_mode(true, 0);
        }
        decryptor
      });
      decryptor.transition_to_key_ratchet(ratchet);
    }

    // Remove old decryptors
    let current_members: Vec<u64> = group
      .members()
      .map(|member| {
        u64::from_be_bytes(
          member
            .credential
            .serialized_content()
            .try_into()
            .unwrap_or([0, 0, 0, 0, 0, 0, 0, 0]),
        )
      })
      .collect();
    self
      .decryptors
      .retain(|&uid, _| current_members.contains(&uid));

    // Update privacy code
    let old_code = self.privacy_code.clone();
    let epoch_authenticator = self.group.as_ref().unwrap().epoch_authenticator();
    self.privacy_code = generate_displayable_code_internal(epoch_authenticator.as_slice(), 30, 5)?;
    if self.privacy_code != old_code {
      debug!("New Voice Privacy Code: {:?}", self.privacy_code);
    }

    self.is_ready = true;

    Ok(())
  }

  /// See [Sender Key Derivation](https://daveprotocol.com/#sender-key-derivation).
  fn get_key_ratchet(&self, user_id: u64) -> Result<HashRatchet, UpdateRatchetsError> {
    if self.status == SessionStatus::PENDING {
      return Err(UpdateRatchetsError::NoEstablishedGroup);
    }
    let Some(group) = &self.group else {
      return Err(UpdateRatchetsError::NoEstablishedGroup);
    };

    let base_secret = group
      .export_secret(
        self.provider.crypto(),
        USER_MEDIA_KEY_BASE_LABEL,
        &user_id.to_le_bytes(),
        AES_GCM_128_KEY_BYTES,
      )
      .map_err(UpdateRatchetsError::ExportingSecretFailed)?;

    trace!("Got base secret for user {:?}", user_id);
    Ok(HashRatchet::new(base_secret.as_slice().to_vec()))
  }

  /// End-to-end encrypt a packet.
  pub fn encrypt<'a>(
    &mut self,
    media_type: MediaType,
    codec: Codec,
    packet: &'a [u8],
  ) -> Result<Cow<'a, [u8]>, EncryptError> {
    if !self.is_ready {
      return Err(EncryptError::NotReady);
    }

    // Return the packet back to the client (passthrough) if the packet is an opus silence packet
    // This may change in the future, see: https://daveprotocol.com/#silence-packets
    if codec == Codec::OPUS && packet == OPUS_SILENCE_PACKET {
      return Ok(Cow::Borrowed(packet));
    }

    let mut encrypted_packet = Vec::new();
    self.encrypt_into(media_type, codec, packet, &mut encrypted_packet)?;

    Ok(Cow::Owned(encrypted_packet))
  }

  /// End-to-end encrypt a packet into a provided buffer, which is resized to fit the encrypted packet.
  pub fn encrypt_into(
    &mut self,
    media_type: MediaType,
    codec: Codec,
    packet: &[u8],
    encrypted_packet: &mut Vec<u8>,
  ) -> Result<(), EncryptError> {
    if !self.is_ready {
      return Err(EncryptError::NotReady);
    }

    // Return the packet back to the client (passthrough) if the packet is an opus silence packet
    // This may change in the future, see: https://daveprotocol.com/#silence-packets
    if codec == Codec::OPUS && packet == OPUS_SILENCE_PACKET {
      encrypted_packet.clear();
      encrypted_packet.extend_from_slice(packet);
      return Ok(());
    }

    match self
      .encryptor
      .encrypt_to_vec(&media_type, codec, packet, encrypted_packet)
    {
      Err(EncryptorEncryptError::MissingKeyRatchet) => Err(EncryptError::NotReady),
      result => Ok(result?),
    }
  }

  /// End-to-end encrypt an opus packet.
  /// This is the shorthand for `encrypt(MediaType.AUDIO, Codec.OPUS, packet)`
  pub fn encrypt_opus<'a>(&mut self, packet: &'a [u8]) -> Result<Cow<'a, [u8]>, EncryptError> {
    self.encrypt(MediaType::AUDIO, Codec::OPUS, packet)
  }

  /// Get encryption stats.
  pub fn get_encryption_stats(&self, media_type: Option<MediaType>) -> Option<&EncryptionStats> {
    Some(&self.encryptor.stats[media_type.unwrap_or(MediaType::AUDIO) as usize])
  }

  /// Decrypt an end-to-end encrypted packet.
  pub fn decrypt(
    &mut self,
    user_id: u64,
    media_type: MediaType,
    packet: &[u8],
  ) -> Result<Vec<u8>, DecryptError> {
    let mut frame = vec![0u8; Decryptor::get_max_plaintext_byte_size(media_type, packet.len())];
    let frame_length = self.decrypt_into(user_id, media_type, packet, &mut frame)?;

    frame.truncate(frame_length);
    Ok(frame)
  }

  /// Decrypt an end-to-end encrypted packet into a provided buffer, returning the number of bytes written.
  /// To keep parity with libdave, this writes as much as the buffer allows,
  /// the provided buffer should at least be the length of the encrypted packet.
  pub fn decrypt_into(
    &mut self,
    user_id: u64,
    media_type: MediaType,
    packet: &[u8],
    frame: &mut [u8],
  ) -> Result<usize, DecryptError> {
    let Some(decryptor) = self.decryptors.get_mut(&user_id) else {
      return Err(DecryptError::NoDecryptorForUser);
    };

    Ok(decryptor.decrypt(media_type, packet, frame)?)
  }

  /// Get decryption stats.
  pub fn get_decryption_stats(
    &self,
    user_id: u64,
    media_type: MediaType,
  ) -> Result<Option<&DecryptionStats>, NoDecryptorForUser> {
    let Some(decryptor) = self.decryptors.get(&user_id) else {
      return Err(NoDecryptorForUser);
    };

    Ok(Some(&decryptor.stats[media_type as usize]))
  }

  /// Get the IDs of the users in the current group. None will be returned if there is no group.
  pub fn get_user_ids(&self) -> Option<Vec<u64>> {
    self.group.as_ref().map(|group| {
      group
        .members()
        .map(|member| {
          u64::from_be_bytes(
            member
              .credential
              .serialized_content()
              .try_into()
              .unwrap_or([0, 0, 0, 0, 0, 0, 0, 0]),
          )
        })
        .collect()
    })
  }

  /// Check whether a user's key ratchet is in passthrough mode
  pub fn can_passthrough(&self, user_id: u64) -> bool {
    let Some(decryptor) = self.decryptors.get(&user_id) else {
      return false;
    };

    decryptor.can_passthrough()
  }

  /// Set whether passthrough mode is enabled on all decryptors. The transition expiry (in seconds) when disabling passthrough mode defaults to 10 seconds
  /// Enabling passthrough mode allows unencrypted frames until it is disabled, and also applies to decryptors created afterwards.
  pub fn set_passthrough_mode(&mut self, passthrough_mode: bool, transition_expiry: Option<u32>) {
    self.passthrough_mode = passthrough_mode;
    for decryptor in self.decryptors.values_mut() {
      decryptor
        .transition_to_passthrough_mode(passthrough_mode, transition_expiry.unwrap_or(10) as usize);
    }
  }
}

/// Clears stored values, wiping them from memory first.
fn wipe_values(values: &mut HashMap<Vec<u8>, Vec<u8>>) {
  for value in values.values_mut() {
    value.zeroize();
  }
  values.clear();
}

/// Gets the ID of the user an add proposal is for
fn added_user_id(add_proposal: &AddProposal) -> Result<u64, ProcessProposalsError> {
  add_proposal
    .key_package()
    .leaf_node()
    .credential()
    .serialized_content()
    .try_into()
    .map(u64::from_be_bytes)
    .map_err(ProcessProposalsError::CredentialContentConvertFailed)
}

/// Validates all credentials are basic and non-repeating
/// See https://github.com/discord/libdave/blob/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169/cpp/src/mls/session.cpp#L486-L499
fn validate_roster(roster: impl IntoIterator<Item = Credential>) -> Result<(), RosterError> {
  let mut user_ids = HashSet::new();
  for credential in roster {
    if credential.credential_type() != CredentialType::Basic {
      return Err(RosterError::UnexpectedCredentialType);
    }
    let user_id = u64::from_be_bytes(
      credential
        .serialized_content()
        .try_into()
        .map_err(RosterError::CredentialContentConvertFailed)?,
    );
    if !user_ids.insert(user_id) {
      return Err(RosterError::DuplicateUser(user_id));
    }
  }
  Ok(())
}

/// Validates the roster that results from applying proposals
fn validate_projected_roster<'a>(
  group: &MlsGroup,
  proposals: impl Iterator<Item = &'a QueuedProposal>,
  update_path: Option<(LeafNodeIndex, &LeafNode)>,
) -> Result<(), RosterError> {
  let mut roster: HashMap<LeafNodeIndex, Credential> = group
    .members()
    .map(|member| (member.index, member.credential))
    .collect();
  let mut added = Vec::new();

  for queued_proposal in proposals {
    match queued_proposal.proposal() {
      Proposal::Add(add_proposal) => {
        added.push(add_proposal.key_package().leaf_node().credential().clone());
      }
      Proposal::Remove(remove_proposal) => {
        roster.remove(&remove_proposal.removed());
      }
      Proposal::Update(update_proposal) => {
        if let Sender::Member(index) = queued_proposal.sender() {
          roster.insert(*index, update_proposal.leaf_node().credential().clone());
        }
      }
      _ => {}
    }
  }

  if let Some((committer, leaf_node)) = update_path {
    roster.insert(committer, leaf_node.credential().clone());
  }

  validate_roster(roster.into_values().chain(added))
}

/// Whether a commit references exactly the proposals that are queued.
fn covers_queued_proposals(group: &MlsGroup, staged_commit: &StagedCommit) -> bool {
  let mut committed: Vec<&ProposalRef> = staged_commit
    .queued_proposals()
    .map(|proposal| proposal.proposal_reference_ref())
    .collect();
  let mut queued: Vec<&ProposalRef> = group
    .pending_proposals()
    .map(|proposal| proposal.proposal_reference_ref())
    .collect();
  committed.sort_unstable_by_key(|proposal_ref| proposal_ref.as_slice());
  queued.sort_unstable_by_key(|proposal_ref| proposal_ref.as_slice());
  committed == queued
}

fn validate_staged_commit(
  group: &MlsGroup,
  staged_commit: &StagedCommit,
  committer: LeafNodeIndex,
) -> Result<(), ProcessCommitError> {
  if staged_commit
    .queued_proposals()
    .any(|proposal| proposal.proposal_or_ref_type() != ProposalOrRefType::Reference)
  {
    return Err(ProcessCommitError::UnexpectedNonRefProposal);
  }

  // A commit can only reference proposals we have queued, but it could leave some of them out,
  // such as the removal of a member.
  if !covers_queued_proposals(group, staged_commit) {
    return Err(ProcessCommitError::QueuedProposalsNotCovered);
  }

  // An update path replaces the leaf node of the committer, it must not change who they are.
  if let Some(leaf_node) = staged_commit.update_path_leaf_node()
    && group.member(committer) != Some(leaf_node.credential())
  {
    return Err(ProcessCommitError::CommitterCredentialChanged);
  }

  let update_path = staged_commit
    .update_path_leaf_node()
    .map(|leaf_node| (committer, leaf_node));
  validate_projected_roster(group, staged_commit.queued_proposals(), update_path)?;

  Ok(())
}

/// Validates that a commit only adds users that are recognized.
/// Members that are already in the group are not checked.
fn validate_added_users(
  staged_commit: &StagedCommit,
  recognized_user_ids: Option<&[u64]>,
) -> Result<(), ProcessCommitError> {
  let Some(recognized_user_ids) = recognized_user_ids else {
    return Ok(());
  };

  for add_proposal in staged_commit.add_proposals() {
    let user_id = add_proposal
      .add_proposal()
      .key_package()
      .leaf_node()
      .credential()
      .serialized_content()
      .try_into()
      .map(u64::from_be_bytes)
      .map_err(RosterError::CredentialContentConvertFailed)?;
    if !recognized_user_ids.contains(&user_id) {
      return Err(ProcessCommitError::UnexpectedUser(user_id));
    }
  }

  Ok(())
}

impl Debug for DaveSession {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("DaveSession")
      .field("protocol_version", &self.protocol_version)
      .field("user_id", &self.user_id())
      .field("channel_id", &self.channel_id())
      .field("is_ready", &self.is_ready)
      .field("status", &self.status)
      .finish()
  }
}

impl Drop for DaveSession {
  fn drop(&mut self) {
    self.wipe_storage();
  }
}
