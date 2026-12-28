use p256::{ecdsa::SigningKey, elliptic_curve::Generate};
use zeroize::Zeroize;

/// A signing key pair. This is needed if you want to pass your own key pair or store the key pair for later.
///
/// The private key is wiped from memory when the key pair is dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct SigningKeyPair {
  pub private: Vec<u8>,
  pub public: Vec<u8>,
}

impl SigningKeyPair {
  /// Generate a signing key pair.
  pub fn generate() -> Self {
    let signing_key = SigningKey::generate();
    let mut private = signing_key.to_bytes();

    let key_pair = SigningKeyPair {
      private: private.to_vec(),
      public: signing_key
        .verifying_key()
        .to_sec1_point(false)
        .to_bytes()
        .to_vec(),
    };
    private.as_mut_slice().zeroize();

    key_pair
  }
}

impl Drop for SigningKeyPair {
  fn drop(&mut self) {
    self.private.zeroize();
  }
}
