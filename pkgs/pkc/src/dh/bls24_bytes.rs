//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! BLS24-509 Diffie-Hellman byte bags.

use dash_types::make_sbytes;

/// Raw shared secret length (G2 compressed).
pub const BLS24_SHARED_LEN: usize = 256;

make_sbytes! {
  /// A Diffie-Hellman shared key, `sk * peer_pk`.
  Bls24Shared, BLS24_SHARED_LEN, nocodec
}
