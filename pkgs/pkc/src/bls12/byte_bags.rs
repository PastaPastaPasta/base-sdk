//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! BLS (shared) key and signature byte bags.

use super::public_hash::Bls12PkHash;

use bitcoin_hashes::sha256d::Hash as Sha256d;
use dash_num::Hash256;
use dash_types::{make_bytes, make_sbytes, Hashable, Numeric};

/// Raw BLS public key length (G1 compressed).
pub const BLS12_PK_LEN: usize = 48;

/// Raw BLS signature length (G2 compressed).
pub const BLS12_SIG_LEN: usize = 96;

/// Raw BLS secret key length (scalar).
pub const BLS12_SK_LEN: usize = 32;

make_bytes! {
  /// BLS public key bytes (48 bytes, unvalidated).
  Bls12PkBytes, BLS12_PK_LEN
}

impl Hashable for Bls12PkBytes {
  type Hash = Bls12PkHash;

  fn hash(&self) -> Self::Hash {
    Bls12PkHash::from_bytes(Sha256d::hash(self.as_bytes()).to_byte_array())
  }
}

make_bytes! {
  /// BLS signature bytes (96 bytes, unvalidated).
  Bls12SigBytes, BLS12_SIG_LEN
}

impl Hashable for Bls12SigBytes {
  type Hash = Hash256;

  fn hash(&self) -> Self::Hash {
    Hash256::from_lendian(Sha256d::hash(self.as_bytes()).to_byte_array())
  }
}

make_sbytes! {
  /// BLS secret key bytes (32 bytes, zeroized on drop).
  Bls12SkBytes, BLS12_SK_LEN
}

impl Hashable for Bls12SkBytes {
  type Hash = Hash256;

  fn hash(&self) -> Self::Hash {
    Hash256::from_lendian(Sha256d::hash(self.as_bytes()).to_byte_array())
  }
}
