//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! C bindings to the BLS12-381 keys, signatures and threshold shares.

#[expect(unsafe_code, reason = "C ABI")]
mod exports;
mod public;
mod secret;
mod signature;
