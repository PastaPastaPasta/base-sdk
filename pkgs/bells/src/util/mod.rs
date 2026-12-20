//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Routines shared by BLS schemes over any pairing-friendly curve.

mod macros;
mod repr;

pub mod threshold;

pub use crate::__impl_folds as impl_folds;
pub use crate::__impl_group_ops as impl_group_ops;
pub use crate::__impl_ref_ops as impl_ref_ops;

pub use repr::Repr;
