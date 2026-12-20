//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! HKE encapsulation key byte bag.

use dash_types::make_bytes;

/// Raw HKE encapsulation key length, an ML-KEM-768 key and a compressed point.
pub const HKE_EK_LEN: usize = 1217;

make_bytes! {
  /// HKE encapsulation key bytes (1217 bytes, unvalidated), the ML-KEM-768
  /// key `ek` followed by the point `B`.
  HkeEkBytes, HKE_EK_LEN, fwd, nocodec
}
