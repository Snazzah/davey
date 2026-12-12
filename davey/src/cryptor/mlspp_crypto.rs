//! A module that has converted MLS++'s functions needed for [Sender Key Derivation][1].
//!
//! A problem I ran into is that when trying to use OpenMLS' [`openmls::tree::sender_ratchet::RatchetSecret`] for [Sender Key Derivation][1]
//! is that when trying to derive tree secrets, the library gives a `CryptoError::HkdfOutputLengthInvalid` due to
//! the secret length being 16 bytes, while the requested size is different.
//!
//! In OpenMLS's implementation, these lengths are more harshly enforced, while in MLS++, they are resized to match.
//! So this file is for running over necessary functions that depend on `derive_tree_secret`. Don't like how long that took to figure out.
//!
//! [1]: https://daveprotocol.com/#sender-key-derivation

use hmac::{Hmac, Mac};
use openmls::prelude::{
  TlsSerialize, TlsSize, VLBytes,
  tls_codec::{self, Serialize},
};
use sha2::Sha256;
use tracing::{debug, trace};
use zeroize::{Zeroize, Zeroizing};

use crate::errors::InvalidLength;

#[derive(Debug, TlsSerialize, TlsSize)]
pub struct KdfLabel {
  length: u16,
  label: VLBytes,
  context: VLBytes,
}

/// Output length of SHA-256
const HASH_LENGTH: usize = 32;

// https://github.com/cisco/mlspp/blob/f7924fc87f77f60a0ea8488615c9fb46c7b386e6/lib/hpke/src/hkdf.cpp#L63
fn hkdf_expand(prk: &[u8], info: &[u8], size: usize) -> Result<Zeroizing<Vec<u8>>, InvalidLength> {
  // Whole blocks are reserved up front, growing would leave an unwiped copy behind
  let mut okm = Zeroizing::new(Vec::with_capacity(size.next_multiple_of(HASH_LENGTH)));
  let mut i: u8 = 0;
  let mut ti = Zeroizing::new([0u8; HASH_LENGTH]);
  while okm.len() < size {
    let mut hmac = Hmac::<Sha256>::new_from_slice(prk).map_err(|_| InvalidLength)?;
    // T(1) has no previous block
    if i != 0 {
      hmac.update(ti.as_slice());
    }
    i += 1;
    hmac.update(info);
    hmac.update(&[i]);

    let mut output = hmac.finalize().into_bytes();
    ti.copy_from_slice(&output);
    output.as_mut_slice().zeroize();

    okm.extend_from_slice(ti.as_slice());
  }

  okm.resize(size, 0);
  Ok(okm)
}

// https://github.com/cisco/mlspp/blob/f7924fc87f77f60a0ea8488615c9fb46c7b386e6/src/crypto.cpp#L177
fn expand_with_label(
  secret: &[u8],
  label: &str,
  context: &[u8],
  length: usize,
) -> Result<Zeroizing<Vec<u8>>, InvalidLength> {
  let mls_label = format!("MLS 1.0 {label}");
  trace!(
    "KDF expand with label \"{}\" with context {:x?}",
    &mls_label, context
  );
  let kdf_label = KdfLabel {
    length: length as u16,
    label: mls_label.as_bytes().into(),
    context: context.into(),
  };
  trace!("  label: {:x?}", kdf_label);
  let info = kdf_label
    .tls_serialize_detached()
    .expect("failed to serialize kdf label");
  trace!("  serialized info: {:x?}", info);
  hkdf_expand(secret, &info, length)
}

// https://github.com/cisco/mlspp/blob/f7924fc87f77f60a0ea8488615c9fb46c7b386e6/src/crypto.cpp#L195
pub fn derive_tree_secret(
  secret: &[u8],
  label: &str,
  generation: u32,
  length: usize,
) -> Result<Zeroizing<Vec<u8>>, InvalidLength> {
  debug!(
    "Derive tree secret with label \"{}\" in generation {} of length {}",
    label, generation, length
  );
  expand_with_label(secret, label, &generation.to_be_bytes(), length)
}
