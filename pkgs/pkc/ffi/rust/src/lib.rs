//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! C bindings to cryptographic primitives for the Dash Base SDK.

#![no_std]

extern crate alloc;
extern crate std;

mod error;
#[expect(unsafe_code, reason = "C ABI")]
mod exports;
mod id;
mod prelude;
mod public;
mod scheme;
mod secret;
mod signature;
