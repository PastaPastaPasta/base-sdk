//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! ML-DSA secret key byte bag.

use dash_types::make_sbytes;

/// Raw ML-DSA secret key (seed) length.
pub const MLDSA_SK_LEN: usize = 32;

make_sbytes! {
  /// ML-DSA-65 secret key seed.
  MlDsaSkBytes, MLDSA_SK_LEN, nocodec
}
