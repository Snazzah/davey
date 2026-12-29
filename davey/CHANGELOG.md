# Changelog

All notable changes to this project will be documented in this file.

## 0.4.0 - 2026-12-29

### Breaking:

- `DaveSession::process_commit` now takes `recognized_user_ids`, which gets checked against the users the commit adds, as users can leave after their add proposal was queued. A commit adding an unrecognized user fails with `ProcessCommitError::UnexpectedUser`. Pass `None` to skip the check. (parity with [libdave](https://github.com/discord/libdave/commit/6bc06a0a32badf6fe2114da081fc552621c24b34)) ([#36](https://github.com/Snazzah/davey/pull/36))

### Fixed:

- H.264 and H.265 frames that are not Annex B, such as frames of length prefixed NAL units, are now fully encrypted instead of being parsed as if they were, which left parts of them unencrypted. (parity with [libdave](https://github.com/discord/libdave/commit/49c359cb86b7a04c60946f6cdbf51e75ff5894a3)) ([#36](https://github.com/Snazzah/davey/pull/36))
- A trailing H.264 NAL unit that is only its header byte is no longer dropped. (parity with [libdave](https://github.com/discord/libdave/commit/49c359cb86b7a04c60946f6cdbf51e75ff5894a3)) ([#36](https://github.com/Snazzah/davey/pull/36))
- `DaveSession::set_external_sender` now keeps the pending group, with its queued proposals and pending commit, when given the external sender it already has. Invalid data no longer discards the pending group either. (parity with [libdave](https://github.com/discord/libdave/commit/95549c90bb8db7668e45494382d919165b0b0e5c)) ([#36](https://github.com/Snazzah/davey/pull/36))
- Own commits created earlier in an epoch are now accepted as long as they cover exactly the queued proposals, instead of only the latest one. Up to 16 are kept per epoch. (parity with [libdave](https://github.com/discord/libdave/commit/785b86ba92498b719f8cdb320b1653cf53657794)) ([#36](https://github.com/Snazzah/davey/pull/36))
- Encrypting an empty or truncated VP8 frame, or an H.265 frame with a truncated NAL unit header, no longer panics. These frames are now fully encrypted, matching libdave. (ref: https://github.com/Snazzah/davey/security/advisories/GHSA-jmjf-m293-6gpg)
- Commits that leave out queued proposals are now rejected (`ProcessCommitError::QueuedProposalsNotCovered`). Previously a commit could omit the removal of a member, keeping them in the group. (ref: https://github.com/Snazzah/davey/security/advisories/GHSA-38xc-325j-wg73)
- Commits that change the credential of the committer are now rejected (`ProcessCommitError::CommitterCredentialChanged`). Previously a member could take on the identity of another user. (ref: https://github.com/Snazzah/davey/security/advisories/GHSA-38xc-325j-wg73)
- Proposals that are already queued are now refused (`ProcessProposalsError::DuplicateProposal`). Previously a duplicate stayed queued after the proposal was revoked. (ref: https://github.com/Snazzah/davey/security/advisories/GHSA-38xc-325j-wg73)
- `process_proposals` now applies a message completely or not at all. An error leaves the queued proposals and pending commit untouched. (ref: https://github.com/Snazzah/davey/security/advisories/GHSA-38xc-325j-wg73)
- `process_proposals` now also checks already queued proposals against the expected user IDs, if they are passed. (ref: https://github.com/Snazzah/davey/security/advisories/GHSA-38xc-325j-wg73)

## 0.3.0 - 2026-12-28

### Breaking:

- Updated `openmls` to 0.10, `openmls_traits`, `openmls_basic_credential` and `openmls_rust_crypto` to 0.7. OpenMLS types are part of the public API, such as the ones returned from `DaveSession::group`, `DaveSession::epoch`, `DaveSession::own_leaf_index`, `DaveSession::ciphersuite` and `DaveSession::get_epoch_authenticator`, and the ones contained in errors. If you also depend on OpenMLS directly, update it to the same version. ([#35](https://github.com/Snazzah/davey/pull/35))
- The minimum supported Rust version is now 1.94, as required by OpenMLS.

### Fixed:

- Updated OpenMLS to fix vulnerabilities where a malformed MLS message could crash the process or block the thread for several seconds: https://github.com/openmls/openmls/security/advisories/GHSA-gc79-23g3-8g52, https://github.com/openmls/openmls/security/advisories/GHSA-rrmv-c79f-cf5r & https://github.com/openmls/openmls/security/advisories/GHSA-w62v-gv48-63rh ([#35](https://github.com/Snazzah/davey/pull/35))
- Updated cryptography dependencies, which fixes possible timing side channels in P-256 operations. (ref: https://rustsec.org/advisories/RUSTSEC-2026-0387.html)

## 0.2.1 - 2026-12-11

### Added:

- `aws-lc` feature to use AWS-LC for media encryption and decryption on supported native targets. ([#28](https://github.com/Snazzah/davey/pull/28))

### Changed:

- Faster H.264/H.265 start-code scanning. ([#27](https://github.com/Snazzah/davey/pull/27))
- Media counters are now indexed directly by media type. ([#30](https://github.com/Snazzah/davey/pull/30))

### Fixed:

- The welcomed group is no longer deleted from storage along with the pending group when processing a welcome. ([#31](https://github.com/Snazzah/davey/pull/31))
- The H.264 PPS ID scan is now bounded to the current NAL unit, and slices without a complete PPS ID are fully encrypted. ([#32](https://github.com/Snazzah/davey/pull/32))
- Secrets are no longer written to trace logs.
- Media key material is now zeroized once it is replaced, erased or dropped. This covers the hash ratchet's secrets, derived keys and nonces, HKDF intermediates, the encryptor's key domain identity and the AES-GCM cipher state.
- The stored MLS group state is now zeroized when the session is reset or dropped.
- `SigningKeyPair` now zeroizes its private key when dropped. Since it now implements `Drop`, its fields can no longer be moved out of it, use `std::mem::take` instead.

## 0.2.0 - 2026-11-01

### Breaking:

- `DaveSession::process_commit` and `DaveSession::process_welcome` no longer update keys. Call `DaveSession::prepare_transition` with the transition ID and `protocol_version` afterwards, and the key used to encrypt packets is only switched once that transition is executed with `DaveSession::execute_transition`, unless the transition ID is 0. (parity with [libdave's sample](https://github.com/discord/libdave/blob/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169/samples/typescript/DaveSessionManager.ts#L85-L114))
- `DaveSession::reinit` now keeps the current encryption and decryption keys until the next transition replaces them, so `is_ready` stays `true`. (parity with libdave)
- `DaveSession::process_commit` now returns `true` if the transition should be prepared, or `false` if the commit was ignored because there is no established group or queued proposals, instead of failing with `NoGroup` or `PendingGroup`. (ref: https://github.com/discord/libdave/commit/68f7c021ceed7556fc3bc708f59d7c7ac23c827d)
- `DaveSession::process_welcome` now takes a `recognized_user_ids` argument that gets checked against the users in the welcome group. (parity with [libdave v1.2.0](https://github.com/discord/libdave/releases/tag/v1.2.0/cpp))
- `EncryptionStats` and `DecryptionStats` fields are now `u64`. (parity with libdave)
- `EncryptError::EncryptionFailed` now contains an `EncryptorEncryptError`.
- `DecryptorDecryptError::NoValidCryptorFound` was replaced with more specific errors: `MissingKeyRatchet`, `InvalidNonce`, `MissingCryptor` and `DecryptionFailure`.

### Added:

- `DaveSession::prepare_transition` and `DaveSession::execute_transition` for handling opcodes 21 and 22. Preparing a downgrade to protocol version 0 keeps the current decryption keys usable for 10 seconds.
- `DaveSession::can_encrypt` to check whether the session has a key to encrypt with.
- `DaveSession::encrypt_into` and `DaveSession::decrypt_into` to encrypt and decrypt into your own buffer, so it can be reused between packets.
- `EncryptionStats::missing_keys` and `DecryptionStats::missing_keys` for the number of encryptions and decryptions that failed due to a missing key, and `DecryptionStats::invalid_nonces` for the number of decryptions that failed due to an invalid nonce.

### Fixed:

- Enabling passthrough mode now also applies to decryptors created afterwards.
- Group IDs are now checked when processing welcomes. (parity with [libdave v1.2.0](https://github.com/discord/libdave/releases/tag/v1.2.0/cpp) & [v1.2.1](https://github.com/discord/libdave/releases/tag/v1.2.1/cpp))
- Welcomes are now only accepted for the most recently created key package. (parity with libdave)
- Own commits are only accepted if they exactly match the pending commit.
- Passthrough mode can now only shorten the cipher manager expiry, not extend it. (ref: https://github.com/discord/libdave/commit/48e6232e0884e4774576184b9031c1a9ac19a604)
- Decrypting with a newer key generation can now only shorten the expiry of older generations, not extend it. (parity with libdave)
- Missing nonces that arrive early are now tracked. (ref: https://github.com/discord/libdave/commit/65be1a4476e41219b536dba15ab919f66b2a63b4)
- Missing nonces are now limited to 1000 tracked nonces instead of a window of the last 1000 nonces, so older frames can still be decrypted. (ref: https://github.com/discord/libdave/commit/3bdd9fdf1c45b29d45b62e4b228ce627f9b9f707)
- Fixed LEB128 not being read correctly in some cases.
- LEB128 sizes that don't fit in the frame or `usize` are now rejected. (ref: https://github.com/discord/libdave/commit/7cb36a39a1a215be986e42ebb048d3509c49ca95)
- `DecryptionStats::attempts` now only counts actual decryption attempts, not every key ratchet that was tried. (parity with libdave)
- Duplicate key ratchet installs are now ignored. (ref: https://github.com/discord/libdave/commit/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169)
- Re-installing the encryption key of the current epoch no longer restarts the nonce sequence, which reused nonces. (ref: https://github.com/discord/libdave/commit/d3bac61ff5f0541af3e6751de34b3d5d48349eed)
- Duplicate user IDs are now rejected in proposals, welcomes and commits. (parity with libdave)
- Proposals and commits are now checked for their wire format, epoch, content type and sender, and commits are rejected without queued proposals or with non-reference proposals. (parity with libdave)
- Welcomes are no longer lost when the members being added were proposed before the latest batch of proposals.
- The newest key is now tried first when decrypting.
- Only Opus audio silence packets are passed through.
- Encrypting with an unknown codec now encrypts the full frame instead of panicking. (parity with libdave)
- Reduced buffer allocations in encryption and decryption. ([#18](https://github.com/Snazzah/davey/issues/18))

## 0.1.0 - 2025-12-19

Initial release.
