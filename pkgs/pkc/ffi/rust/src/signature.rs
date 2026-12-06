//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Signatures and the operations they start.

use crate::error::Status;

use dash_pkc::bls::{BlsScIetf, BlsSignature, BLS_SIG_LEN};

type Sig = BlsSignature<BlsScIetf>;

/// `dashpkc_bls_sig`.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[repr(C)]
pub struct Signature {
  bytes: [u8; BLS_SIG_LEN],
}

impl Signature {
  pub(crate) fn new(sig: &Sig) -> Self {
    Self { bytes: sig.to_bytes() }
  }

  pub(crate) fn parse(&self) -> Result<Sig, Status> {
    Ok(Sig::from_bytes(&self.bytes)?)
  }

  /// Parses `bytes`.
  pub(crate) fn from_bytes(bytes: &[u8; BLS_SIG_LEN]) -> Result<Self, Status> {
    Ok(Self::new(&Sig::from_bytes(bytes)?))
  }
}
