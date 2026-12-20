//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Envelopes encrypted to BLS24-509 public keys.

use crate::bls24::public::PublicKey;
use crate::status::Status;

use dash_pkc::dh::{Bls24EsEnvelope, Bls24EsMultiEnvelope, BLS24_MAX_ENVELOPE_LEN, BLS24_MAX_MULTI_RECIPIENTS};

/// Bounds the ciphertexts of a multi-recipient envelope by their count, before
/// a list of that length is split or copied.
///
/// # Errors
///
/// Returns `IndexTooLarge` past [`BLS24_MAX_MULTI_RECIPIENTS`].
pub(crate) fn check_recipients(count: usize) -> Result<(), Status> {
  if count > BLS24_MAX_MULTI_RECIPIENTS {
    return Err(Status::IndexTooLarge);
  }
  Ok(())
}

/// Bounds the ciphertext bytes of an envelope before they are copied. The
/// envelope's constructor then bounds its encoded length.
///
/// # Errors
///
/// Returns `EnvelopeTooLarge` past [`BLS24_MAX_ENVELOPE_LEN`].
fn check_payload(len: usize) -> Result<(), Status> {
  if len > BLS24_MAX_ENVELOPE_LEN {
    return Err(Status::EnvelopeTooLarge);
  }
  Ok(())
}

/// Builds the envelope of the ephemeral key `eph` and `ciphertext`.
///
/// # Errors
///
/// Fails as [`Bls24EsEnvelope::new`] does, or as the parser does.
pub(crate) fn envelope(eph: &PublicKey, ciphertext: &[u8]) -> Result<Bls24EsEnvelope, Status> {
  let eph = eph.parse()?;
  check_payload(ciphertext.len())?;
  Ok(Bls24EsEnvelope::new(eph, ciphertext.to_vec())?)
}

/// Builds the envelope of the ephemeral key `eph` and one ciphertext per
/// recipient.
///
/// # Errors
///
/// Fails as [`Bls24EsMultiEnvelope::new`] does, or as the parser does.
pub(crate) fn multi_envelope(eph: &PublicKey, ciphertexts: &[&[u8]]) -> Result<Bls24EsMultiEnvelope, Status> {
  let eph = eph.parse()?;
  check_recipients(ciphertexts.len())?;
  check_payload(
    ciphertexts
      .iter()
      .fold(0, |sum, ciphertext| sum.saturating_add(ciphertext.len())),
  )?;
  let ciphertexts = ciphertexts.iter().map(|ciphertext| ciphertext.to_vec()).collect();
  Ok(Bls24EsMultiEnvelope::new(eph, ciphertexts)?)
}
