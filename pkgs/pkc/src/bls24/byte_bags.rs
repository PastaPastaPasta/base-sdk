//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! BLS24-509 key and signature byte bags.

use super::public_hash::Bls24PkHash;

use bitcoin_hashes::sha256d::Hash as Sha256d;
use dash_num::Hash256;
use dash_types::{make_bytes, make_sbytes, Hashable, Numeric};

/// Raw BLS24-509 public key length (G2 compressed).
pub const BLS24_PK_LEN: usize = 256;

/// Raw BLS24-509 signature length (G1 compressed).
pub const BLS24_SIG_LEN: usize = 64;

/// Raw BLS24-509 secret key length (scalar).
pub const BLS24_SK_LEN: usize = 52;

make_bytes! {
  /// BLS24-509 public key bytes (256 bytes, unvalidated).
  Bls24PkBytes, BLS24_PK_LEN
}

impl Hashable for Bls24PkBytes {
  type Hash = Bls24PkHash;

  fn hash(&self) -> Self::Hash {
    Bls24PkHash::from_bytes(Sha256d::hash(self.as_bytes()).to_byte_array())
  }
}

make_bytes! {
  /// BLS24-509 signature bytes (64 bytes, unvalidated).
  Bls24SigBytes, BLS24_SIG_LEN
}

impl Hashable for Bls24SigBytes {
  type Hash = Hash256;

  fn hash(&self) -> Self::Hash {
    Hash256::from_lendian(Sha256d::hash(self.as_bytes()).to_byte_array())
  }
}

make_sbytes! {
  /// BLS24-509 secret key bytes (52 bytes, zeroized on drop).
  Bls24SkBytes, BLS24_SK_LEN
}

impl Hashable for Bls24SkBytes {
  type Hash = Hash256;

  fn hash(&self) -> Self::Hash {
    Hash256::from_lendian(Sha256d::hash(self.as_bytes()).to_byte_array())
  }
}
