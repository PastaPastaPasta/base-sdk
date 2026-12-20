//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Error types for SLH-DSA operations.

use super::context::SLHDSA_CTX_MAX_LEN;

/// Errors produced by SLH-DSA operations.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, thiserror::Error)]
pub enum SlhDsaError {
  /// context string is longer than `SLHDSA_CTX_MAX_LEN` bytes
  #[error("context string is longer than {} bytes", SLHDSA_CTX_MAX_LEN)]
  InvalidContext,
  /// signature verification failed
  #[error("signature verification failed")]
  VerifyFailed,
}
