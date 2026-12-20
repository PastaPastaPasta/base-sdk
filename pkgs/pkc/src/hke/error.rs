//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Error types for HKE operations.

/// Errors produced by HKE operations.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, thiserror::Error)]
pub enum HkeError {
  /// capsule point is not a compressed secp256k1 point
  #[error("capsule point is not a compressed secp256k1 point")]
  InvalidCapsule,
  /// master secret expands to the zero scalar
  #[error("master secret expands to the zero scalar")]
  InvalidDecapKey,
  /// encapsulation key is not a valid ML-KEM-768 key and compressed point
  #[error("encapsulation key is not a valid ML-KEM-768 key and compressed point")]
  InvalidEncapKey,
  /// envelope is shorter than a capsule and a tag
  #[error("envelope is shorter than a capsule and a tag")]
  InvalidEnvelope,
  /// envelope does not authenticate under this key
  #[error("envelope does not authenticate under this key")]
  Open,
  /// plaintext is too long to seal
  #[error("plaintext is too long to seal")]
  Seal,
}
