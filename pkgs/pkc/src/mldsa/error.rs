//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Error types for ML-DSA operations.

use super::context::MLDSA_CTX_MAX_LEN;

/// Errors produced by ML-DSA operations.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, thiserror::Error)]
pub enum MlDsaError {
  /// context string is longer than `MLDSA_CTX_MAX_LEN` bytes
  #[error("context string is longer than {} bytes", MLDSA_CTX_MAX_LEN)]
  InvalidContext,
  /// signature bytes are malformed
  #[error("signature bytes are malformed")]
  InvalidSignature,
  /// signing exhausted the rejection bound
  #[error("signing exhausted the rejection bound")]
  SignFailed,
  /// signature verification failed
  #[error("signature verification failed")]
  VerifyFailed,
}
