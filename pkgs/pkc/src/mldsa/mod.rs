//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! ML-DSA-65 (FIPS 204) signatures.

mod context;
mod error;
mod public_bytes;
mod secret_bytes;
mod sig_bytes;

pub use context::{MlDsaCtxStr, MLDSA_CTX_MAX_LEN};
pub use error::MlDsaError;
pub use public_bytes::{MlDsaPkBytes, MLDSA_PK_LEN};
pub use secret_bytes::{MlDsaSkBytes, MLDSA_SK_LEN};
pub use sig_bytes::{MlDsaSigBytes, MLDSA_SIG_LEN};

cfg_if::cfg_if! {
  if #[cfg(feature = "mldsa")] {
    #[doc(hidden)]
    mod assertions;
    mod public_ops;
    mod secret_ops;
    mod sig_ops;

    pub use public_ops::MlDsaPublicKey;
    pub use secret_ops::MlDsaSecretKey;
    pub use sig_ops::MlDsaSignature;
  }
}
