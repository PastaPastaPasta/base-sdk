//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! BLS12-381 keys, signatures and threshold shares.

mod byte_bags;
mod public_hash;

pub use byte_bags::{Bls12PkBytes, Bls12SigBytes, Bls12SkBytes, BLS12_PK_LEN, BLS12_SIG_LEN, BLS12_SK_LEN};
pub use public_hash::{Bls12PkHash, BLS12_PK_HASH_LEN};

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

    pub use public_ops::Bls12PublicKey;
    pub use group::{Bls12PointRepr, G1Affine, G2Affine, G1, G2};
    pub use scalar::Fr;
    pub use secret_ops::Bls12SecretKey;
    pub use share_ops::{Bls12PkShare, Bls12SigShare, Bls12SkShare};
    pub use sig_basic::Bls12Signature;
  }
}
