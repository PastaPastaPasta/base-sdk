//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Diffie-Hellman shared secrets and the encryption over them.

mod bls24_bytes;
mod bls_bytes;
#[cfg(feature = "bls")]
mod bls_ops;
mod ecdsa_bytes;
#[cfg(feature = "ecdsa")]
mod ecdsa_ops;

pub use bls24_bytes::{Bls24Shared, BLS24_SHARED_LEN};
pub use bls_bytes::{
  BlsEsEnvelopeBytes, BlsEsMultiEnvelopeBytes, BlsShared, BLS_IV_SEED_LEN, BLS_MAX_MULTI_RECIPIENTS, BLS_SHARED_LEN,
};
#[cfg(feature = "bls")]
pub use bls_ops::{BlsEsEnvelope, BlsEsMultiEnvelope};
pub use ecdsa_bytes::{EcdsaShared, ECDSA_SHARED_LEN};
