//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Common utilities shared by FFI crates.

#![no_std]

extern crate alloc;

mod error;
mod prelude;

#[expect(unsafe_code, reason = "C ABI")]
pub mod allocator;
#[expect(unsafe_code, reason = "pointer manipulation")]
pub mod memops;

pub use error::FfiInvalidInput;
