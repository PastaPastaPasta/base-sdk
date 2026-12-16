//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Re-exports for no_std compatibility.

pub(crate) use alloc::alloc::{alloc_zeroed, dealloc};
pub(crate) use alloc::vec::Vec;
