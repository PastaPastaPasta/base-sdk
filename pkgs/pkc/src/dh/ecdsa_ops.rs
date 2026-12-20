//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Static-static AES-256-CBC envelopes over secp256k1.

use super::ecdsa_bytes::EcdsaShared;
use crate::aes::{decrypt_cbcpkcs7, encrypt_cbcpkcs7, AES_BLOCK_LEN, AES_KEY_LEN};
use crate::ecdsa::{EcdsaError, EcdsaPublicKey, EcdsaSecretKey};
use crate::prelude::*;

use rand_core::CryptoRng;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Derive the AES-256 key of an envelope, SHA-256 over the compressed shared
/// point. Compatible with libsecp256k1-generated default hashes.
fn sha256dh_key(shared: &EcdsaShared) -> Zeroizing<[u8; AES_KEY_LEN]> {
  let mut key = Zeroizing::new([0u8; AES_KEY_LEN]);
  Sha256::new_with_prefix(shared.as_bytes()).finalize_into((&mut *key).into());
  key
}

impl EcdsaSecretKey {
  /// Encrypt a plaintext to a peer under a random IV, keyed by SHA-256 over
  /// the compressed shared point.
  ///
  /// The envelope is the IV followed by the PKCS#7-padded ciphertext. It
  /// carries no MAC.
  pub fn encrypt_ss_aes256cbcpkcs7_unauth_sha256dh(
    &self,
    peer_pk: &EcdsaPublicKey,
    plaintext: &[u8],
    rng: &mut impl CryptoRng,
  ) -> Vec<u8> {
    let mut iv = <[u8; AES_BLOCK_LEN]>::default();
    rng.fill_bytes(&mut iv);
    self.encrypt_ss_aes256cbcpkcs7_unauth_sha256dh_with(peer_pk, &iv, plaintext)
  }

  /// Encrypt a plaintext to a peer under a given IV.
  pub(crate) fn encrypt_ss_aes256cbcpkcs7_unauth_sha256dh_with(
    &self,
    peer_pk: &EcdsaPublicKey,
    iv: &[u8; AES_BLOCK_LEN],
    plaintext: &[u8],
  ) -> Vec<u8> {
    let key = sha256dh_key(&self.dh_exchange(peer_pk));
    let mut envelope = iv.to_vec();
    envelope.extend_from_slice(&encrypt_cbcpkcs7(&key, iv, plaintext)); // nosemgrep: codec-no-raw-extend
    envelope
  }

  /// Decrypt an envelope from a peer, keyed by SHA-256 over the compressed
  /// shared point.
  ///
  /// Without authentication the decrypt outcome is a padding oracle that
  /// reveals the plaintext. Authenticate the envelope before decrypting, or
  /// keep every failure hidden from its sender.
  ///
  /// # Errors
  ///
  /// Returns `InvalidCiphertext` when the envelope is shorter than two blocks,
  /// is not a whole number of blocks, or ends in malformed padding.
  pub fn decrypt_ss_aes256cbcpkcs7_unauth_sha256dh(
    &self,
    peer_pk: &EcdsaPublicKey,
    envelope: &[u8],
  ) -> Result<Zeroizing<Vec<u8>>, EcdsaError> {
    let (iv, ciphertext) = envelope
      .split_first_chunk::<AES_BLOCK_LEN>()
      .ok_or(EcdsaError::InvalidCiphertext)?;
    let key = sha256dh_key(&self.dh_exchange(peer_pk));
    decrypt_cbcpkcs7(&key, iv, ciphertext).ok_or(EcdsaError::InvalidCiphertext)
  }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::sha256dh_key;
  use crate::ecdsa::{Compression, EcdsaError, EcdsaPublicKey, EcdsaSecretKey};
  use crate::prelude::*;

  use dash_dev::rng::SeededRng;
  use dash_dev::{arr_from_hex, vec_from_hex, Corpus};
  use rstest::rstest;
  use serde::Deserialize;

  #[derive(Deserialize)]
  struct KeyVector {
    sk_a: String,
    sk_b: String,
  }

  #[derive(Deserialize)]
  struct EnvelopeVector {
    sk_a: String,
    pk_a: String,
    sk_b: String,
    plaintext: String,
  }

  fn sk(hex: &str) -> EcdsaSecretKey {
    EcdsaSecretKey::from_bytes(&arr_from_hex(hex), Compression::Compressed).unwrap()
  }

  #[rstest]
  fn dashj_key() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "ecdsa_envelope");
    for (key, v) in corpus.value::<BTreeMap<String, KeyVector>>("key") {
      let (a, b) = (sk(&v.sk_a), sk(&v.sk_b));
      let key = arr_from_hex::<32>(&key);
      assert_eq!(*sha256dh_key(&a.dh_exchange(&b.public_key())), key);
      assert_eq!(*sha256dh_key(&b.dh_exchange(&a.public_key())), key);
    }
  }

  /// Alice's encryption reproduces the envelope under its IV, and Bob opens it
  /// against Alice's published public key.
  #[rstest]
  fn dashj_envelope() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "ecdsa_envelope");
    for (envelope, v) in corpus.value::<BTreeMap<String, EnvelopeVector>>("envelope") {
      let (a, b) = (sk(&v.sk_a), sk(&v.sk_b));
      let pk_a = EcdsaPublicKey::from_bytes(&vec_from_hex(&v.pk_a)).unwrap();
      assert_eq!(a.public_key(), pk_a);
      let envelope = vec_from_hex(&envelope);
      let iv = envelope[..16].try_into().unwrap();
      assert_eq!(
        a.encrypt_ss_aes256cbcpkcs7_unauth_sha256dh_with(&b.public_key(), iv, v.plaintext.as_bytes()),
        envelope
      );
      let opened = b.decrypt_ss_aes256cbcpkcs7_unauth_sha256dh(&pk_a, &envelope).unwrap();
      assert_eq!(*opened, v.plaintext.as_bytes());
    }
  }

  #[rstest]
  fn roundtrip_under_a_random_iv() {
    let (a, b) = (sk(&"11".repeat(32)), sk(&"22".repeat(32)));
    let mut rng = SeededRng(1);
    let envelope = a.encrypt_ss_aes256cbcpkcs7_unauth_sha256dh(&b.public_key(), b"message", &mut rng);
    let opened = b
      .decrypt_ss_aes256cbcpkcs7_unauth_sha256dh(&a.public_key(), &envelope)
      .unwrap();
    assert_eq!(*opened, b"message");
  }

  #[rstest]
  #[case::empty(0)]
  #[case::iv_only(16)]
  #[case::partial_block(40)]
  fn decrypt_rejects_a_malformed_envelope(#[case] len: usize) {
    let (a, b) = (sk(&"11".repeat(32)), sk(&"22".repeat(32)));
    assert_eq!(
      b.decrypt_ss_aes256cbcpkcs7_unauth_sha256dh(&a.public_key(), &vec![0u8; len]),
      Err(EcdsaError::InvalidCiphertext)
    );
  }
}
