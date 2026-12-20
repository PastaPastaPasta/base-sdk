//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Compile-time checks.

use crate::exports::Context;

use dash_pow::X11;

use core::mem::{align_of, size_of};

const _: () = assert!(size_of::<Context>() == 256, "the C header declares 256 bytes");
const _: () = assert!(
  size_of::<X11>() <= size_of::<Context>(),
  "the state outgrew the context"
);
const _: () = assert!(
  align_of::<X11>() <= align_of::<Context>(),
  "the state needs a wider alignment"
);
