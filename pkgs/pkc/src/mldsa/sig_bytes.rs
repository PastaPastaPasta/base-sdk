//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! ML-DSA signature byte bag.

use dash_types::make_bytes;

/// Raw ML-DSA-65 signature length.
pub const MLDSA_SIG_LEN: usize = 3309;

make_bytes! {
  /// ML-DSA-65 signature bytes, unvalidated.
  MlDsaSigBytes, MLDSA_SIG_LEN, fwd, nocodec
}
