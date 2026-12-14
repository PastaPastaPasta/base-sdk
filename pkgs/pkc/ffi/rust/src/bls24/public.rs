//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Public keys and the operations they start.

use crate::bls24::parse_all;
use crate::bls24::signature::Signature;
use crate::prelude::*;
use crate::status::Status;

use dash_pkc::bls24::{Bls24PublicKey, BLS24_PK_LEN, BLS24_SK_LEN};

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

  /// Verifies `sig` over a 32-byte digest.
  ///
  /// # Errors
  ///
  /// Returns `VerifyFailed` when `sig` does not verify, or fails as the
  /// parsers do.
  pub(crate) fn verify_digest(&self, digest: &[u8; 32], sig: &Signature) -> Result<(), Status> {
    Ok(self.parse()?.verify_digest(digest, &sig.parse()?)?)
  }

  /// Verifies `sig` over `msg`.
  ///
  /// # Errors
  ///
  /// Returns `VerifyFailed` when `sig` does not verify, or fails as the
  /// parsers do.
  pub(crate) fn verify_message(&self, msg: &[u8], sig: &Signature) -> Result<(), Status> {
    Ok(self.parse()?.verify_message(msg, &sig.parse()?)?)
  }

  /// Verifies the proof of possession `pop`.
  ///
  /// # Errors
  ///
  /// Returns `VerifyFailed` when `pop` does not verify, or fails as the
  /// parsers do.
  pub(crate) fn verify_possession(&self, pop: &Signature) -> Result<(), Status> {
    Ok(self.parse()?.verify_possession(&pop.parse()?)?)
  }

  /// Adds the generator times `tweak` to the key.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24PublicKey::add_tweak`] does, or as the parser does.
  pub(crate) fn add_tweak(&self, tweak: &[u8; BLS24_SK_LEN]) -> Result<Self, Status> {
    Ok(Self::new(&self.parse()?.add_tweak(tweak)?))
  }

  /// Multiplies the key by `tweak`.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24PublicKey::mul_tweak`] does, or as the parser does.
  pub(crate) fn mul_tweak(&self, tweak: &[u8; BLS24_SK_LEN]) -> Result<Self, Status> {
    Ok(Self::new(&self.parse()?.mul_tweak(tweak)?))
  }

  /// Negates the key.
  ///
  /// # Errors
  ///
  /// Fails as the parser does.
  pub(crate) fn negate(&self) -> Result<Self, Status> {
    Ok(Self::new(&self.parse()?.negate()?))
  }

  /// Sums `pks`.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24PublicKey::aggregate`] does, or as the parser does.
  pub(crate) fn aggregate(pks: &[Self]) -> Result<Self, Status> {
    let keys = parse_all(pks, Self::parse)?;
    let refs: Vec<_> = keys.iter().collect();
    Ok(Self::new(&Bls24PublicKey::aggregate(&refs)?))
  }
}
