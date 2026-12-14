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
  // TODO(kwvg): retire aliases after downstream migration.
  pub use crate::bls12::{
    Bls12PkBytes as BlsPkBytes, Bls12PkHash as BlsPkHash, Bls12SigBytes as BlsSigBytes, Bls12SkBytes as BlsSkBytes,
    BLS12_PK_HASH_LEN as BLS_PK_HASH_LEN, BLS12_PK_LEN as BLS_PK_LEN, BLS12_SIG_LEN as BLS_SIG_LEN,
    BLS12_SK_LEN as BLS_SK_LEN,
  };
  #[cfg(feature = "bls")]
  pub use crate::bls12::{
    Bls12PkShare as BlsPkShare, Bls12PointRepr as BlsPointRepr, Bls12PublicKey as BlsPublicKey,
    Bls12SecretKey as BlsSecretKey, Bls12SigShare as BlsSigShare, Bls12Signature as BlsSignature,
    Bls12SkShare as BlsSkShare, Fr, G1Affine, G2Affine, G1, G2,
  };
}
