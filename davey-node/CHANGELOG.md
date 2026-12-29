# Changelog

All notable changes to this project will be documented in this file.

## 0.2.3 - 2026-12-29

### Added:

- `DAVESession#processCommit` now has an optional `recognizedUserIds` argument that gets checked against the users the commit adds, as users can leave after their add proposal was queued. (parity with [libdave](https://github.com/discord/libdave/commit/6bc06a0a32badf6fe2114da081fc552621c24b34)) ([#36](https://github.com/Snazzah/davey/pull/36))

### Fixed:

- H.264 and H.265 frames that are not Annex B, such as frames of length prefixed NAL units, are now fully encrypted instead of being parsed as if they were, which left parts of them unencrypted. (parity with [libdave](https://github.com/discord/libdave/commit/49c359cb86b7a04c60946f6cdbf51e75ff5894a3)) ([#36](https://github.com/Snazzah/davey/pull/36))
- A trailing H.264 NAL unit that is only its header byte is no longer dropped. (parity with [libdave](https://github.com/discord/libdave/commit/49c359cb86b7a04c60946f6cdbf51e75ff5894a3)) ([#36](https://github.com/Snazzah/davey/pull/36))
- `DAVESession#setExternalSender` now keeps the pending group, with its queued proposals and pending commit, when given the external sender it already has. Invalid data no longer discards the pending group either. (parity with [libdave](https://github.com/discord/libdave/commit/95549c90bb8db7668e45494382d919165b0b0e5c)) ([#36](https://github.com/Snazzah/davey/pull/36))
- Own commits created earlier in an epoch are now accepted as long as they cover exactly the queued proposals, instead of only the latest one. Up to 16 are kept per epoch. (parity with [libdave](https://github.com/discord/libdave/commit/785b86ba92498b719f8cdb320b1653cf53657794)) ([#36](https://github.com/Snazzah/davey/pull/36))
- Encrypting an empty or truncated VP8 frame, or an H.265 frame with a truncated NAL unit header, no longer aborts the process. These frames are now fully encrypted. (ref: https://github.com/Snazzah/davey/security/advisories/GHSA-jmjf-m293-6gpg)
- Commits that leave out queued proposals are now rejected. Previously a commit could omit the removal of a member, keeping them in the group. (ref: https://github.com/Snazzah/davey/security/advisories/GHSA-38xc-325j-wg73)
- Commits that change the credential of the committer are now rejected. Previously a member could take on the identity of another user. (ref: https://github.com/Snazzah/davey/security/advisories/GHSA-38xc-325j-wg73)
- Proposals that are already queued are now refused. Previously a duplicate stayed queued after the proposal was revoked. (ref: https://github.com/Snazzah/davey/security/advisories/GHSA-38xc-325j-wg73)
- `processProposals` now applies a message completely or not at all. An error leaves the queued proposals and pending commit untouched. (ref: https://github.com/Snazzah/davey/security/advisories/GHSA-38xc-325j-wg73)
- `processProposals` now also checks already queued proposals against the expected user IDs, if they are passed. (ref: https://github.com/Snazzah/davey/security/advisories/GHSA-38xc-325j-wg73)

## 0.2.2 - 2026-12-28

### Changed:

- Building from source now requires Rust 1.94 or newer. Prebuilt binaries are not affected.

### Fixed:

- Updated the internal OpenMLS dependency to fix vulnerabilities where a malformed MLS message could crash the process or block the thread for several seconds: https://github.com/openmls/openmls/security/advisories/GHSA-gc79-23g3-8g52, https://github.com/openmls/openmls/security/advisories/GHSA-rrmv-c79f-cf5r & https://github.com/openmls/openmls/security/advisories/GHSA-w62v-gv48-63rh ([#35](https://github.com/Snazzah/davey/pull/35))
- Updated internal cryptography dependencies, which fixes possible timing side channels in P-256 operations. (ref: https://rustsec.org/advisories/RUSTSEC-2026-0387.html)

## 0.2.1 - 2026-12-11

### Changed:

- Faster H.264/H.265 start-code scanning. ([#27](https://github.com/Snazzah/davey/pull/27))
- WASM builds now use SIMD.
- Updated NAPI-RS dependencies.

### Fixed:

- Fixed zeroizing secrets in the internal `davey` crate.
- The welcomed group is no longer deleted from storage along with the pending group when processing a welcome. ([#31](https://github.com/Snazzah/davey/pull/31))
- The H.264 PPS ID scan is now bounded to the current NAL unit, and slices without a complete PPS ID are fully encrypted. ([#32](https://github.com/Snazzah/davey/pull/32))

## 0.2.0 - 2026-11-01

### Breaking:

- `DAVESession#processCommit` and `DAVESession#processWelcome` no longer update keys. Call `DAVESession#prepareTransition` with the transition ID and `protocolVersion` afterwards, and the key used to encrypt packets is only switched once that transition is executed with `DAVESession#executeTransition`, unless the transition ID is 0. (parity with [libdave's sample](https://github.com/discord/libdave/blob/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169/samples/typescript/DaveSessionManager.ts#L85-L114))
- `DAVESession#reinit` now keeps the current encryption and decryption keys until the next transition replaces them, so `ready` stays `true`. (parity with libdave)
- `DAVESession#processCommit` now returns `true` if the transition should be prepared, or `false` if the commit was ignored because there is no established group or queued proposals, instead of throwing. (ref: https://github.com/discord/libdave/commit/68f7c021ceed7556fc3bc708f59d7c7ac23c827d)

### Added:

- `DAVESession#processWelcome` now has an optional `recognizedUserIds` argument that gets checked against the users in the welcome group. (parity with [libdave v1.2.0](https://github.com/discord/libdave/releases/tag/v1.2.0/cpp))
- `DAVESession#prepareTransition` and `DAVESession#executeTransition` for handling opcodes 21 and 22. Preparing a downgrade to protocol version 0 keeps the current decryption keys usable for 10 seconds.
- `DAVESession#canEncrypt` to check whether the session has a key to encrypt with.
- `EncryptionStats#missingKeys` and `DecryptionStats#missingKeys` for the number of encryptions and decryptions that failed due to a missing key, and `DecryptionStats#invalidNonces` for the number of decryptions that failed due to an invalid nonce.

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
- `DecryptionStats#attempts` now only counts actual decryption attempts, not every key ratchet that was tried. (parity with libdave)
- Duplicate key ratchet installs are now ignored. (ref: https://github.com/discord/libdave/commit/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169)
- Re-installing the encryption key of the current epoch no longer restarts the nonce sequence, which reused nonces. (ref: https://github.com/discord/libdave/commit/d3bac61ff5f0541af3e6751de34b3d5d48349eed)
- Duplicate user IDs are now rejected in proposals, welcomes and commits. (parity with libdave)
- Proposals and commits are now checked for their wire format, epoch, content type and sender, and commits are rejected without queued proposals or with non-reference proposals. (parity with libdave)
- Welcomes are no longer lost when the members being added were proposed before the latest batch of proposals.
- The newest key is now tried first when decrypting.
- Only Opus audio silence packets are passed through.
- Encrypting with an unknown codec now encrypts the full frame instead of panicking. (parity with libdave)
- Encryption and decryption stats no longer overflow past 32-bit values.
- Reduced buffer allocations in encryption and decryption. ([#18](https://github.com/Snazzah/davey/issues/18))

## 0.1.12 - 2026-06-20

### Fixed:

- Fixed libdave parity, improved reliability in encryption and video processing ([#17](https://github.com/Snazzah/davey/issues/17))
- Updated NAPI-RS and emapi to fix WASM builds.

## 0.1.11 - 2026-03-28

### Fixed:

Updated internal dependencies to fix vulnerabilities: https://github.com/cryspen/libcrux/security/advisories/GHSA-435g-fcv3-8j26 & https://github.com/cryspen/hpke-rs/security/advisories/GHSA-g433-pq76-6cmf

## 0.1.10 - 2026-03-02

### Fixed:

Updated the internal OpenMLS dependency to fix a high severity vulnerability: https://github.com/advisories/GHSA-8x3w-qj7j-gqhf

## 0.1.9 - 2025-12-19

### Added:

Support for H265, VP8, VP9 and AV1 encryption.

## 0.1.8 - 2025-11-17

### Fixed:

- Fixed an issue with setting passthrough mode not properly setting the expiry.

## 0.1.7 - 2025-09-23

### Added:

- Added support for H264 encryption.

## 0.1.6 - 2025-06-10

### Fixed:

- Forced resulting commits to only include proposal references. This problem resulted in voice servers not accepting our commits that have add proposals in them.

## 0.1.5 - 2025-06-05

### Fixed:

- `DAVESession` will no longer create a decryptor for itself.
- Fixed an issue where on cleaning up expiring ciphers, it actually cleaned up valid ones.

## 0.1.4 - 2025-06-01

### Fixed:

- Using `DAVESession.canPassthrough` on a user ID that doesn't have a decryptor now just returns `false` instead of throwing an error.
- Fixed return type for `DAVESession.getVerificationCode`.
- Decryptors of users that have left the group will now be removed rather than retained.

## 0.1.3 - 2025-05-27

### Added

- `DAVESession.epoch`
- `DAVESession.ownLeafIndex`

### Changed

- Bumped Node-API version to 6

## 0.1.2 - 2025-04-04

### Added

- Functions for decryptor passthrough: `DAVESession.canPassthrough`, `DAVESession.setPassthroughMode`

### Fixed:

- Fixed setting an external sender possibly not re-creating the group.

## 0.1.1 - 2025-03-21

### Fixed:

- Fixed an issue where encryption did not properly set the codec and led to encryption failures.

## 0.1.0 - 2025-03-21

### Added

- Initial version of package.
