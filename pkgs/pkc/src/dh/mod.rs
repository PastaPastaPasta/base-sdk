//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Diffie-Hellman shared secrets and the encryption over them.

mod bls12_bytes;
#[cfg(feature = "bls")]
mod bls12_ops;
mod bls24_bytes;
#[cfg(feature = "bls24")]
mod bls24_ops;
mod ecdsa_bytes;
#[cfg(feature = "ecdsa")]
mod ecdsa_ops;

#[cfg(feature = "bls")]
pub(crate) use bls12_ops::{iv_chain, iv_of};

#[doc(hidden)]
pub use alias::*;
pub use bls12_bytes::{
  Bls12EsEnvelopeBytes, Bls12EsMultiEnvelopeBytes, Bls12Shared, BLS12_IV_SEED_LEN, BLS12_MAX_MULTI_RECIPIENTS,
  BLS12_SHARED_LEN,
};
#[cfg(feature = "bls")]
pub use bls12_ops::{Bls12EsEnvelope, Bls12EsMultiEnvelope};
pub use bls24_bytes::{
  Bls24EsEnvelopeBytes, Bls24EsMultiEnvelopeBytes, Bls24Shared, BLS24_MAX_ENVELOPE_LEN, BLS24_MAX_MULTI_RECIPIENTS,
  BLS24_SHARED_LEN, BLS24_TAG_LEN,
};
#[cfg(feature = "bls24")]
pub use bls24_ops::{Bls24EsEnvelope, Bls24EsMultiEnvelope};
pub use ecdsa_bytes::{EcdsaShared, ECDSA_SHARED_LEN};

#[doc(hidden)]
mod alias {
  // TODO(kwvg): retire aliases after downstream migration.
  #[cfg(feature = "bls")]
  pub use super::{Bls12EsEnvelope as BlsEsEnvelope, Bls12EsMultiEnvelope as BlsEsMultiEnvelope};
  pub use super::{
    Bls12EsEnvelopeBytes as BlsEsEnvelopeBytes, Bls12EsMultiEnvelopeBytes as BlsEsMultiEnvelopeBytes,
    Bls12Shared as BlsShared, BLS12_IV_SEED_LEN as BLS_IV_SEED_LEN,
    BLS12_MAX_MULTI_RECIPIENTS as BLS_MAX_MULTI_RECIPIENTS, BLS12_SHARED_LEN as BLS_SHARED_LEN,
  };
}
