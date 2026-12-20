//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! ML-KEM-768 (FIPS 203) key encapsulation.

mod capsule;
mod decap_bytes;
mod encap_bytes;
mod error;

pub use capsule::{MlKemCapsule, MlKemShared, MLKEM_CAPSULE_LEN, MLKEM_SHARED_LEN};
pub use decap_bytes::{MlKemDkBytes, MLKEM_DK_LEN};
pub use encap_bytes::{MlKemEkBytes, MLKEM_EK_LEN};
pub use error::MlKemError;

cfg_if::cfg_if! {
  if #[cfg(feature = "mlkem")] {
    #[doc(hidden)]
    mod assertions;
    mod decap_ops;
    mod encap_ops;

    pub use decap_ops::MlKemDecapKey;
    pub use encap_ops::MlKemEncapKey;
  }
}
