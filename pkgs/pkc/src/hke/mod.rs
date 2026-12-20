//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! PQ/T hybrid key encapsulation, HKE of ELIP-0222, and envelopes under it.

mod capsule;
mod decap_bytes;
mod encap_bytes;
mod envelope;
mod error;

pub use capsule::{HkeCapsule, HkeShared, HKE_CAPSULE_LEN, HKE_SHARED_LEN};
pub use decap_bytes::{HkeDkBytes, HKE_DK_LEN};
pub use encap_bytes::{HkeEkBytes, HKE_EK_LEN};
pub use envelope::{HkeEnvelope, HKE_TAG_LEN};
pub use error::HkeError;

cfg_if::cfg_if! {
  if #[cfg(feature = "hke")] {
    #[doc(hidden)]
    mod assertions;
    mod decap_ops;
    mod elip;
    mod encap_ops;
    mod envelope_ops;
    mod ug;

    pub use decap_ops::HkeDecapKey;
    pub use encap_ops::HkeEncapKey;
  }
}
