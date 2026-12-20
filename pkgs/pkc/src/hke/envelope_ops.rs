//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Envelopes under HKE, a capsule then AES-256-GCM keyed by HKDF-SHA256.

use super::capsule::{HkeCapsule, HkeShared};
use super::decap_ops::HkeDecapKey;
use super::encap_ops::HkeEncapKey;
use super::envelope::{HkeEnvelope, CT_MAX_LEN};
use super::error::HkeError;
use crate::aes::{decrypt_gcm_hkdfsha256, encrypt_gcm_hkdfsha256, STACK_WIPE_LEN};
use crate::prelude::*;

use aes_gcm::P_MAX;
use hkdf::Hkdf;
use rand_core::CryptoRng;
use sha2::Sha256;
use zeroize::{zeroize_stack, Zeroizing};

/// HKDF-SHA256 info string, which versions the envelope.
const LABEL: &[u8] = b"UG-envelope/aes256gcm/v1";

/// The HKDF state of one envelope, its shared secret as the key.
fn hkdf(shared: &HkeShared) -> Option<Hkdf<Sha256>> {
  let hkdf = hkdf_keyed(shared);
  zeroize_stack::<STACK_WIPE_LEN>();
  hkdf
}

/// Keys HKDF out of line, so that `zeroize_stack` reaches the padded key
/// HMAC leaves behind.
#[inline(never)]
fn hkdf_keyed(shared: &HkeShared) -> Option<Hkdf<Sha256>> {
  // The shared secret is uniform, so it keys HKDF-Expand directly.
  Hkdf::<Sha256>::from_prk(shared.as_bytes()).ok()
}

/// Seal a plaintext under the secret a capsule carries.
fn seal(shared: &HkeShared, capsule: HkeCapsule, plaintext: &[u8], aad: &[u8]) -> Result<HkeEnvelope, HkeError> {
  let ciphertext = hkdf(shared)
    .and_then(|hkdf| encrypt_gcm_hkdfsha256(&hkdf, &[LABEL], plaintext, aad))
    .ok_or(HkeError::Seal)?;
  HkeEnvelope::new(capsule, ciphertext).map_err(|_| HkeError::Seal)
}

impl HkeEncapKey {
  /// Seal a plaintext to this key under a fresh capsule, authenticating
  /// `aad` alongside it.
  ///
  /// # Errors
  ///
  /// Returns `Seal` when the plaintext is too long for AES-256-GCM.
  pub fn encrypt_es_aes256gcm_hkdfsha256(
    &self,
    plaintext: &[u8],
    aad: &[u8],
    rng: &mut impl CryptoRng,
  ) -> Result<HkeEnvelope, HkeError> {
    if !u64::try_from(plaintext.len()).is_ok_and(|len| len <= P_MAX) {
      return Err(HkeError::Seal);
    }
    let (shared, capsule) = self.encapsulate(rng);
    seal(&shared, capsule, plaintext, aad)
  }
}

impl HkeDecapKey {
  /// Open an envelope sealed to this key, checking `aad` alongside it.
  ///
  /// # Errors
  ///
  /// Returns `InvalidCapsule` when the capsule's point does not lift, and
  /// `Open` when the envelope was not sealed to this key with this `aad`,
  /// or was altered.
  pub fn decrypt_es_aes256gcm_hkdfsha256(
    &self,
    envelope: &HkeEnvelope,
    aad: &[u8],
  ) -> Result<Zeroizing<Vec<u8>>, HkeError> {
    let shared = self.decapsulate(envelope.capsule())?;
    let ct_len = u64::try_from(envelope.ciphertext().len());
    if !ct_len.is_ok_and(|len| len <= CT_MAX_LEN) {
      return Err(HkeError::Open);
    }
    hkdf(&shared)
      .and_then(|hkdf| decrypt_gcm_hkdfsha256(&hkdf, &[LABEL], envelope.ciphertext(), aad))
      .ok_or(HkeError::Open)
  }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use crate::hke::{HkeDecapKey, HkeEncapKey, HkeEnvelope, HkeError, HkeShared, HKE_CAPSULE_LEN, HKE_TAG_LEN};
  use crate::prelude::*;
  use crate::tests::hke::*;

  use dash_dev::rng::SeededRng;
  use dash_dev::{arr_from_hex, vec_from_hex, Corpus};
  use rstest::rstest;
  use serde::Deserialize;

  #[derive(Deserialize)]
  struct Vector {
    msk: String,
    shared: String,
    aad: String,
    plaintext: String,
    envelope: String,
  }

  /// Each envelope opens under its master secret, and sealing its plaintext
  /// under its shared secret and capsule yields it again.
  #[rstest]
  fn corpus() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "hke_envelope");
    for v in corpus.vectors::<Vector>("envelopes") {
      let dk = HkeDecapKey::from_bytes(&arr_from_hex(&v.msk)).unwrap();
      let envelope = HkeEnvelope::from_bytes(&vec_from_hex(&v.envelope)).unwrap();
      let (plaintext, aad) = (vec_from_hex(&v.plaintext), vec_from_hex(&v.aad));

      let opened = dk.decrypt_es_aes256gcm_hkdfsha256(&envelope, &aad).unwrap();
      assert_eq!(*opened, plaintext);

      let shared = HkeShared::from_bytes(arr_from_hex(&v.shared));
      let sealed = super::seal(&shared, *envelope.capsule(), &plaintext, &aad).unwrap();
      assert_eq!(sealed, envelope);
    }
  }

  fn seal(ek: &HkeEncapKey, plaintext: &[u8], aad: &[u8]) -> HkeEnvelope {
    ek.encrypt_es_aes256gcm_hkdfsha256(plaintext, aad, &mut SeededRng(1))
      .unwrap()
  }

  #[rstest]
  #[case::empty(b"")]
  #[case::short(b"message")]
  fn round_trips(alice_dk: HkeDecapKey, #[case] plaintext: &[u8]) {
    let envelope = seal(&alice_dk.encap_key(), plaintext, b"aad");
    assert_eq!(envelope.ciphertext().len(), plaintext.len() + HKE_TAG_LEN);
    let parsed = HkeEnvelope::from_bytes(&envelope.to_bytes()).unwrap();
    assert_eq!(parsed, envelope);
    #[cfg(feature = "serde")]
    dash_dev::assert_json_rt(&envelope);
    let opened = alice_dk.decrypt_es_aes256gcm_hkdfsha256(&parsed, b"aad").unwrap();
    assert_eq!(*opened, plaintext);
  }

  /// Another key, other associated data or any altered ciphertext byte fails
  /// to authenticate.
  #[rstest]
  fn refuses_what_was_not_sealed_to_it(alice_dk: HkeDecapKey, bob_dk: HkeDecapKey) {
    let envelope = seal(&alice_dk.encap_key(), b"message", b"aad");
    let open = |dk: &HkeDecapKey, env: &HkeEnvelope, aad: &[u8]| dk.decrypt_es_aes256gcm_hkdfsha256(env, aad);

    assert_eq!(open(&bob_dk, &envelope, b"aad").unwrap_err(), HkeError::Open);
    assert_eq!(open(&alice_dk, &envelope, b"other").unwrap_err(), HkeError::Open);
    let mut ct = envelope.ciphertext().to_vec();
    ct[0] ^= 1;
    let tampered = HkeEnvelope::new(*envelope.capsule(), ct).unwrap();
    assert_eq!(open(&alice_dk, &tampered, b"aad").unwrap_err(), HkeError::Open);
  }

  /// A capsule altered in its ML-KEM part decapsulates to an unrelated key,
  /// which the tag then refuses.
  #[rstest]
  fn refuses_an_altered_capsule(alice_dk: HkeDecapKey) {
    let envelope = seal(&alice_dk.encap_key(), b"message", b"aad");
    let mut bytes = envelope.to_bytes();
    bytes[0] ^= 1;
    let tampered = HkeEnvelope::from_bytes(&bytes).unwrap();
    assert_eq!(
      alice_dk.decrypt_es_aes256gcm_hkdfsha256(&tampered, b"aad").unwrap_err(),
      HkeError::Open
    );
  }

  #[rstest]
  fn refuses_a_short_envelope(alice_dk: HkeDecapKey) {
    let short = vec![0u8; HKE_CAPSULE_LEN + HKE_TAG_LEN - 1];
    assert_eq!(HkeEnvelope::from_bytes(&short).unwrap_err(), HkeError::InvalidEnvelope);
    let capsule = *seal(&alice_dk.encap_key(), b"", b"").capsule();
    let untagged = HkeEnvelope::new(capsule, vec![0u8; HKE_TAG_LEN - 1]);
    assert_eq!(untagged.unwrap_err(), HkeError::InvalidEnvelope);
  }
}
