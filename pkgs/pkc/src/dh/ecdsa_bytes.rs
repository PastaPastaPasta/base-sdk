//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! secp256k1 Diffie-Hellman byte bags.

use dash_types::make_sbytes;

/// Raw shared point length (SEC1 compressed).
pub const ECDSA_SHARED_LEN: usize = 33;

make_sbytes! {
  /// A Diffie-Hellman shared point, `sk * peer_pk`, with the x coordinate at
  /// `[1..]`.
  EcdsaShared, ECDSA_SHARED_LEN, nocodec
}
