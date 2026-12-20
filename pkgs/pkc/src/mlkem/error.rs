//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Error types for ML-KEM operations.

/// Errors produced by ML-KEM operations.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, thiserror::Error)]
pub enum MlKemError {
  /// encapsulation key bytes encode a coefficient outside the field
  #[error("encapsulation key bytes encode a coefficient outside the field")]
  InvalidEncapKey,
  /// decapsulation key comes from its expanded form
  #[error("decapsulation key comes from its expanded form")]
  MissingSeed,
}
