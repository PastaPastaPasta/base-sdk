//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! SLH-DSA public key byte bag.

use dash_types::make_bytes;

/// Raw SLH-DSA-SHA2-128s public key length.
pub const SLHDSA_PK_LEN: usize = 32;

make_bytes! {
  /// SLH-DSA-SHA2-128s public key bytes, `PK.seed || PK.root`.
  SlhDsaPkBytes, SLHDSA_PK_LEN, fwd, nocodec
}
