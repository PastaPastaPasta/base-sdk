//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Signatures and the operations they start.

use crate::status::Status;

use dash_pkc::bls24::{Bls24Signature, BLS24_SIG_LEN};

/// A signature, laid out as `dashpkc_bls24_sig`.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[repr(C)]
pub struct Signature {
  bytes: [u8; BLS24_SIG_LEN],
}

impl Signature {
  pub(crate) fn new(sig: &Bls24Signature) -> Self {
    Self { bytes: sig.to_bytes() }
  }

  /// Decodes the signature bytes.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24Signature::from_bytes`] does.
  pub(crate) fn parse(&self) -> Result<Bls24Signature, Status> {
    Ok(Bls24Signature::from_bytes(&self.bytes)?)
  }

  /// Parses `bytes`.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24Signature::from_bytes`] does.
  pub(crate) fn from_bytes(bytes: &[u8; BLS24_SIG_LEN]) -> Result<Self, Status> {
    Ok(Self::new(&Bls24Signature::from_bytes(bytes)?))
  }
}
