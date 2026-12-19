//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Diffie-Hellman shared keys.

use dash_pkc::dh::{Bls24Shared, BLS24_SHARED_LEN};
use zeroize::{Zeroize, ZeroizeOnDrop};

use core::fmt;

/// A shared key, laid out as `dashpkc_bls24_shared` and wiped on drop.
#[derive(Clone)]
#[repr(C)]
pub struct Shared {
  bytes: [u8; BLS24_SHARED_LEN],
}

impl Shared {
  pub(crate) fn new(shared: &Bls24Shared) -> Self {
    Self {
      bytes: *shared.to_bytes(),
    }
  }
}

impl Drop for Shared {
  fn drop(&mut self) {
    self.zeroize();
  }
}

impl fmt::Debug for Shared {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Shared").finish_non_exhaustive()
  }
}

impl Zeroize for Shared {
  fn zeroize(&mut self) {
    self.bytes.zeroize();
  }
}

impl ZeroizeOnDrop for Shared {}
