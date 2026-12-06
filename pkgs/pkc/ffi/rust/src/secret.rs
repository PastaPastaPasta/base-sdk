//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Secret keys and the operations they start.

use crate::error::Status;
use crate::public::PublicKey;
use crate::signature::Signature;

use dash_pkc::bls::{BlsScIetf, BlsSecretKey, Fr, BLS_SK_LEN};
use zeroize::{Zeroize, ZeroizeOnDrop};

use core::fmt;

type Sk = BlsSecretKey<BlsScIetf>;

/// `dashpkc_bls_sk`, wiped when dropped.
#[derive(Clone)]
#[repr(C)]
pub struct SecretKey {
  bytes: [u8; BLS_SK_LEN],
}

impl SecretKey {
  fn new(sk: &Sk) -> Self {
    Self { bytes: *sk.to_bytes() }
  }

  fn parse(&self) -> Result<Sk, Status> {
    Ok(Sk::from_bytes(&self.bytes)?)
  }

  /// Parses `bytes`, reducing them first with `mod_order`.
  pub(crate) fn from_bytes(bytes: &[u8; BLS_SK_LEN], mod_order: bool) -> Result<Self, Status> {
    let sk = if mod_order {
      Sk::try_from(Fr::from_bendian_reduce(bytes)?)?
    } else {
      Sk::from_bytes(bytes)?
    };
    Ok(Self::new(&sk))
  }

  pub(crate) fn from_seed(seed: &[u8]) -> Result<Self, Status> {
    Ok(Self::new(&Sk::from_ikm(seed)?))
  }

  pub(crate) fn to_pk(&self) -> Result<PublicKey, Status> {
    Ok(PublicKey::new(&self.parse()?.public_key()))
  }

  /// Signs `msg` under the basic scheme.
  pub(crate) fn sign(&self, msg: &[u8]) -> Result<Signature, Status> {
    Ok(Signature::new(&self.parse()?.sign_message(msg)))
  }
}

impl Drop for SecretKey {
  fn drop(&mut self) {
    self.zeroize();
  }
}

impl fmt::Debug for SecretKey {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("SecretKey").finish_non_exhaustive()
  }
}

impl Zeroize for SecretKey {
  fn zeroize(&mut self) {
    self.bytes.zeroize();
  }
}

impl ZeroizeOnDrop for SecretKey {}
