//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! BLS signatures over BLS24-509.

mod byte_bags;
mod error;
mod public_hash;

pub use byte_bags::{Bls24PkBytes, Bls24SigBytes, Bls24SkBytes, BLS24_PK_LEN, BLS24_SIG_LEN, BLS24_SK_LEN};
pub use error::Bls24Error;
pub use public_hash::{Bls24PkHash, BLS24_PK_HASH_LEN};

cfg_if::cfg_if! {
  if #[cfg(feature = "bls24")] {
    mod public_ops;
    mod secret_ops;
    mod share_ops;
    mod sig_aggregate;
    mod sig_ops;
    mod sig_pop;
    mod stack;
    mod tweak_ops;

    pub use public_ops::Bls24PublicKey;
    pub use secret_ops::Bls24SecretKey;
    pub use share_ops::{Bls24PkShare, Bls24SigShare, Bls24SkShare};
    pub use sig_ops::Bls24Signature;
  }
}
