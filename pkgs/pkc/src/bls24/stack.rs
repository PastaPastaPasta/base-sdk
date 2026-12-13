//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Stack wiping around the secret products of BLS24-509.

use bells::p509::Params;
use bells::Bls24Params;

/// Runs a secret operation in a frame below the caller's, then overwrites the
/// stack the curve's secret operations use.
pub(crate) fn wiped<T>(operation: impl FnOnce() -> T) -> T {
  let out = in_own_frame(operation);
  Params::wipe_stack();
  out
}

/// Runs `operation` in a frame of its own.
#[inline(never)]
fn in_own_frame<T>(operation: impl FnOnce() -> T) -> T {
  operation()
}
