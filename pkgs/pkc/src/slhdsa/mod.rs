//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! SLH-DSA-SHA2-128s (FIPS 205) signatures.

mod context;
mod error;
mod public_bytes;
mod secret_bytes;
mod sig_bytes;

pub use context::{SlhDsaCtxStr, SLHDSA_CTX_MAX_LEN};
pub use error::SlhDsaError;
pub use public_bytes::{SlhDsaPkBytes, SLHDSA_PK_LEN};
pub use secret_bytes::{SlhDsaSkBytes, SLHDSA_SK_LEN};
pub use sig_bytes::{SlhDsaSigBytes, SLHDSA_SIG_LEN};

cfg_if::cfg_if! {
  if #[cfg(feature = "slhdsa")] {
    #[doc(hidden)]
    mod assertions;
    mod public_ops;
    mod secret_ops;
    mod sig_ops;

    pub use public_ops::SlhDsaPublicKey;
    pub use secret_ops::SlhDsaSecretKey;
    pub use sig_ops::SlhDsaSignature;
  }
}
