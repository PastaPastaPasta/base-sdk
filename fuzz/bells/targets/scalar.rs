//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Fuzz target for reading scalars and secret keys.

fn main() {
  afl::fuzz!(|data: &[u8]| {
    bells_fuzz::per_curve!(bells_fuzz::scalar, data);
  });
}
