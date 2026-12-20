//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Compile-time checks.

use ml_dsa::{ExpandedSigningKey, MlDsa65};
use zeroize::ZeroizeOnDrop;

/// Compiles only for a type that wipes itself on drop.
#[doc(hidden)]
const fn wiped<T: ZeroizeOnDrop>() {}

// Fails the build if the backend key stops wiping itself on drop.
#[doc(hidden)]
const _: () = wiped::<ExpandedSigningKey<MlDsa65>>();
