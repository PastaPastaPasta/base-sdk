//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Public keys and the operations they start.

use crate::error::Status;
use crate::signature::Signature;

use dash_pkc::bls::{BlsPublicKey, BlsScIetf, BLS_PK_LEN};

type Pk = BlsPublicKey<BlsScIetf>;

/// `dashpkc_bls_pk`.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[repr(C)]
pub struct PublicKey {
  bytes: [u8; BLS_PK_LEN],
}

impl PublicKey {
  pub(crate) fn new(pk: &Pk) -> Self {
    Self { bytes: pk.to_bytes() }
  }

  fn parse(&self) -> Result<Pk, Status> {
    Ok(Pk::from_bytes(&self.bytes)?)
  }

  /// Parses `bytes`.
  pub(crate) fn from_bytes(bytes: &[u8; BLS_PK_LEN]) -> Result<Self, Status> {
    Ok(Self::new(&Pk::from_bytes(bytes)?))
  }

  /// Verifies `sig` over `msg` under the basic scheme.
  pub(crate) fn verify(&self, msg: &[u8], sig: &Signature) -> Result<(), Status> {
    Ok(self.parse()?.verify_message(msg, &sig.parse()?)?)
  }
}
