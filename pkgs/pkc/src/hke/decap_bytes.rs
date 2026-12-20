//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! HKE decapsulation key byte bag.

use dash_types::make_sbytes;

/// Raw HKE decapsulation key (`msk`) length.
pub const HKE_DK_LEN: usize = 32;

make_sbytes! {
  /// HKE decapsulation key, the master secret `msk` (32 bytes).
  HkeDkBytes, HKE_DK_LEN, nocodec
}
