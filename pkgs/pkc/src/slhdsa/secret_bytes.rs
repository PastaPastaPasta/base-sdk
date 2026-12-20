//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! SLH-DSA secret key byte bag.

use dash_types::make_sbytes;

/// Raw SLH-DSA-SHA2-128s secret key (seed) length.
pub const SLHDSA_SK_LEN: usize = 48;

make_sbytes! {
  /// SLH-DSA-SHA2-128s secret key seed, `SK.seed || SK.prf || PK.seed`.
  SlhDsaSkBytes, SLHDSA_SK_LEN, nocodec
}
