//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! ML-DSA public key byte bag.

use dash_types::make_bytes;

/// Raw ML-DSA-65 public key length.
pub const MLDSA_PK_LEN: usize = 1952;

make_bytes! {
  /// ML-DSA-65 public key bytes.
  MlDsaPkBytes, MLDSA_PK_LEN, fwd, nocodec
}
