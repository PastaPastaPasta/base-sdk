//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Signatures and the operations they start.

use crate::error::Status;
use crate::scheme::{dispatch, Rules, Scheme};

use dash_pkc::bls::{BlsSignature, BLS_SIG_LEN};

/// A signature and its scheme tag, laid out as `dashpkc_bls_sig`.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[repr(C)]
pub struct Signature {
  bytes: [u8; BLS_SIG_LEN],
  scheme: i32,
}

impl Signature {
  pub(crate) fn new<S: Rules>(sig: &BlsSignature<S>) -> Self {
    Self {
      bytes: sig.to_bytes(),
      scheme: S::SCHEME.tag(),
    }
  }

  /// Decodes the signature bytes under `S`.
  ///
  /// # Errors
  ///
  /// Fails as [`BlsSignature::from_bytes`] does.
  pub(crate) fn parse<S: Rules>(&self) -> Result<BlsSignature<S>, Status> {
    Ok(BlsSignature::from_bytes(&self.bytes)?)
  }

  pub(crate) const fn tag(&self) -> i32 {
    self.scheme
  }

  /// Parses `bytes` under `scheme`.
  ///
  /// # Errors
  ///
  /// Returns `FfiInvalidInput` when `scheme` names no scheme, or fails as
  /// [`BlsSignature::from_bytes`] does.
  pub(crate) fn from_bytes(scheme: i32, bytes: &[u8; BLS_SIG_LEN]) -> Result<Self, Status> {
    dispatch!(Scheme::try_from(scheme)?, S => Ok(Self::new(&BlsSignature::<S>::from_bytes(bytes)?)))
  }
}
