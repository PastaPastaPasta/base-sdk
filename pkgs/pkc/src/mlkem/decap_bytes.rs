//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! ML-KEM decapsulation key byte bag.

use dash_types::make_sbytes;

/// Raw ML-KEM decapsulation key (seed) length.
pub const MLKEM_DK_LEN: usize = 64;

make_sbytes! {
  /// ML-KEM decapsulation key seed, `d || z`.
  MlKemDkBytes, MLKEM_DK_LEN, nocodec
}
