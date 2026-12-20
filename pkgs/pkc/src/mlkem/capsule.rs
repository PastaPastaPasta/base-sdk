//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! ML-KEM-768 capsule and shared secret, the outputs of encapsulation.

use dash_types::{make_bytes, make_sbytes};

/// Raw ML-KEM-768 capsule length.
pub const MLKEM_CAPSULE_LEN: usize = 1088;

/// Raw ML-KEM shared secret length.
pub const MLKEM_SHARED_LEN: usize = 32;

make_bytes! {
  /// ML-KEM-768 capsule.
  ///
  /// Any bytes are a capsule. A capsule made for another key decapsulates to
  /// a pseudorandom secret.
  MlKemCapsule, MLKEM_CAPSULE_LEN, fwd, nocodec
}

make_sbytes! {
  /// ML-KEM shared secret.
  MlKemShared, MLKEM_SHARED_LEN, nocodec
}
