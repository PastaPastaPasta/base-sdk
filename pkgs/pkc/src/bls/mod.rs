//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Shared definitions between BLS curves.

mod error;
mod schemes;
mod share_id;
mod sig_id;

#[doc(hidden)]
pub use alias::*;
pub use error::BlsError;
pub use schemes::{BlsScChia, BlsScIetf, BlsSchemeId};
pub use share_id::{BlsShareId, BLS_ID_LEN};
pub use sig_id::BlsSigId;

cfg_if::cfg_if! {
  if #[cfg(feature = "bls")] {
    mod scheme_chia;
    mod scheme_ietf;
    pub(crate) mod scheme_ops;

    pub use scheme_ops::BlsScheme;
  }
}

#[doc(hidden)]
mod alias {
  pub use crate::bls12::{
    BlsPkBytes, BlsPkHash, BlsSigBytes, BlsSkBytes, BLS_PK_HASH_LEN, BLS_PK_LEN, BLS_SIG_LEN, BLS_SK_LEN,
  };
  #[cfg(feature = "bls")]
  pub use crate::bls12::{
    BlsPkShare, BlsPointRepr, BlsPublicKey, BlsSecretKey, BlsSigShare, BlsSignature, BlsSkShare, Fr, G1Affine,
    G2Affine, G1, G2,
  };
}
