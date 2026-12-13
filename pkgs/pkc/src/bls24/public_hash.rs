//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Hashed representation of a BLS24-509 public key.

use dash_types::make_bytes;

/// Length of a public key hash.
pub const BLS24_PK_HASH_LEN: usize = 32;

make_bytes! { // nosemgrep: bytes-rev-means-hash
  /// 32-byte public key hash.
  Bls24PkHash, BLS24_PK_HASH_LEN, rev
}
