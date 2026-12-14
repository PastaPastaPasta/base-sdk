//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Threshold participant ids.

use dash_pkc::bls::{BlsShareId, BLS_ID_LEN};
use dash_types::Numeric;

/// A threshold participant id, laid out as `dashpkc_bls_id`.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[repr(C)]
pub struct ShareId {
  bytes: [u8; BLS_ID_LEN],
}

impl ShareId {
  /// The id in the order the curve reduces it, big-endian.
  pub(crate) fn to_pkc(&self) -> BlsShareId {
    BlsShareId::from_lendian(self.bytes)
  }
}
