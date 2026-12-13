//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Error type for BLS24-509 operations.

/// Errors produced by BLS24-509 operations.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, thiserror::Error)]
pub enum Bls24Error {
  /// paired input counts do not match
  #[error("paired input counts differ")]
  CountMismatch,
  /// no items provided for aggregation
  #[error("no items provided for aggregation")]
  EmptyAggregation,
  /// input keying material is too short (need >= 32 bytes)
  #[error("input keying material too short")]
  InvalidKeyMaterial,
  /// public key bytes are not a valid G2 point
  #[error("invalid public key bytes")]
  InvalidPublicKey,
  /// secret key bytes are not a valid scalar
  #[error("invalid secret key bytes")]
  InvalidSecretKey,
  /// signature bytes are not a valid G1 point
  #[error("invalid signature bytes")]
  InvalidSignature,
  /// tweak is not below the group order, or the result is the identity
  #[error("tweak is not below the group order, or the result is the identity")]
  InvalidTweak,
  /// signature verification failed
  #[error("signature verification failed")]
  VerifyFailed,
}
