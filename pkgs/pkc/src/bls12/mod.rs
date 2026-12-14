//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! BLS12-381 keys, signatures and threshold shares.

mod byte_bags;
mod public_hash;

pub use byte_bags::{BlsPkBytes, BlsSigBytes, BlsSkBytes, BLS_PK_LEN, BLS_SIG_LEN, BLS_SK_LEN};
pub use public_hash::{BlsPkHash, BLS_PK_HASH_LEN};

cfg_if::cfg_if! {
  if #[cfg(feature = "bls")] {
    mod macros;
    mod public_ops;
    mod secret_ops;
    mod share_ops;
    mod sig_aggregate;
    mod sig_basic;
    mod sig_pop;
    mod sig_threshold;
    #[expect(unsafe_code, reason = "blst C FFI")]
    #[expect(clippy::same_name_method, reason = "trait impl delegates to method")]
    pub(crate) mod blst_ffi;
    pub(crate) mod chia_h2c;
    pub(crate) mod curve_consts;
    pub(crate) mod group;
    pub(crate) mod scalar;

    pub use public_ops::BlsPublicKey;
    pub use group::{BlsPointRepr, G1Affine, G2Affine, G1, G2};
    pub use scalar::Fr;
    pub use secret_ops::BlsSecretKey;
    pub use share_ops::{BlsPkShare, BlsSigShare, BlsSkShare};
    pub use sig_basic::BlsSignature;
  }
}
