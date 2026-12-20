//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! HKE capsule and shared secret, the outputs of encapsulation.

use dash_types::{make_bytes, make_sbytes};

/// Raw HKE capsule length, an ML-KEM-768 capsule and a compressed point.
pub const HKE_CAPSULE_LEN: usize = 1121;

/// Raw HKE shared secret length.
pub const HKE_SHARED_LEN: usize = 32;

make_bytes! {
  /// HKE capsule (1121 bytes), the ML-KEM-768 capsule `c` followed by the
  /// ephemeral point `E`.
  ///
  /// The point is checked only on decapsulation.
  HkeCapsule, HKE_CAPSULE_LEN, fwd, nocodec
}

make_sbytes! {
  /// HKE shared secret (32 bytes), `K` of ELIP-0222.
  HkeShared, HKE_SHARED_LEN, nocodec
}
