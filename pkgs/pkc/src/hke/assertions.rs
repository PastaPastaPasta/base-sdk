//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Compile-time checks.

use super::envelope::{CT_MAX_LEN, HKE_TAG_LEN};

use aes_gcm::P_MAX;

// Fails the build if the envelope bound drifts from the backend's limit.
#[doc(hidden)]
const _: () = assert!(CT_MAX_LEN == P_MAX + HKE_TAG_LEN as u64);
