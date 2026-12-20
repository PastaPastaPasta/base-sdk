//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! ML-KEM encapsulation key byte bag.

use dash_types::make_bytes;

/// Raw ML-KEM-768 encapsulation key length.
pub const MLKEM_EK_LEN: usize = 1184;

make_bytes! {
  /// ML-KEM-768 encapsulation key bytes, unvalidated.
  MlKemEkBytes, MLKEM_EK_LEN, fwd, nocodec
}
