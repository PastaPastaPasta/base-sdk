//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Public keys and the operations they start.

use crate::status::Status;

use dash_pkc::bls24::{Bls24PublicKey, BLS24_PK_LEN};

/// A public key, laid out as `dashpkc_bls24_pk`.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[repr(C)]
pub struct PublicKey {
  bytes: [u8; BLS24_PK_LEN],
}

impl PublicKey {
  pub(crate) fn new(pk: &Bls24PublicKey) -> Self {
    Self { bytes: pk.to_bytes() }
  }

  /// Decodes the key bytes.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24PublicKey::from_bytes`] does.
  pub(crate) fn parse(&self) -> Result<Bls24PublicKey, Status> {
    Ok(Bls24PublicKey::from_bytes(&self.bytes)?)
  }

  /// Parses `bytes`.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24PublicKey::from_bytes`] does.
  pub(crate) fn from_bytes(bytes: &[u8; BLS24_PK_LEN]) -> Result<Self, Status> {
    Ok(Self::new(&Bls24PublicKey::from_bytes(bytes)?))
  }
}
