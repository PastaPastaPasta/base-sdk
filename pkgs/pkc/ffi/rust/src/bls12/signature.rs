//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Signatures and the operations they start.

use crate::bls::id::ShareId;
use crate::bls::scheme::{dispatch, dispatch_as, parse_all, Identity, Rules, Scheme};
use crate::bls12::public::PublicKey;
use crate::prelude::*;
use crate::status::Status;

use dash_pkc::bls12::{Bls12PublicKey, Bls12SigShare, Bls12Signature, BLS12_SIG_LEN};

/// A signature and its scheme tag, laid out as `dashpkc_bls12_sig`.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[repr(C)]
pub struct Signature {
  bytes: [u8; BLS12_SIG_LEN],
  scheme: i32,
}

impl Signature {
  pub(crate) fn new<S: Rules>(sig: &Bls12Signature<S>) -> Self {
    Self {
      bytes: sig.to_bytes(),
      scheme: S::SCHEME.tag(),
    }
  }

  /// Wraps `sig`, refusing the identity where the rules of `S` refuse it.
  ///
  /// # Errors
  ///
  /// Returns `InvalidSignature` when `sig` is the identity and the rules of `S`
  /// refuse it.
  fn checked<S: Rules>(sig: &Bls12Signature<S>) -> Result<Self, Status> {
    let out = Self::new(sig);
    if S::IDENTITY == Identity::Refused {
      // Every value but the identity parses back.
      out.parse::<S>()?;
    }
    Ok(out)
  }

  /// Decodes the signature bytes under `S`.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls12Signature::from_bytes`] does.
  pub(crate) fn parse<S: Rules>(&self) -> Result<Bls12Signature<S>, Status> {
    Ok(Bls12Signature::from_bytes(&self.bytes)?)
  }

  pub(crate) const fn tag(&self) -> i32 {
    self.scheme
  }

  /// Parses `bytes` under `scheme`.
  ///
  /// # Errors
  ///
  /// Returns `FfiInvalidInput` when `scheme` names no scheme, or fails as
  /// [`Bls12Signature::from_bytes`] does.
  pub(crate) fn from_bytes(scheme: i32, bytes: &[u8; BLS12_SIG_LEN]) -> Result<Self, Status> {
    dispatch!(Scheme::try_from(scheme)?, S => Ok(Self::new(&Bls12Signature::<S>::from_bytes(bytes)?)))
  }

  /// Sums signatures of one scheme.
  ///
  /// # Errors
  ///
  /// Returns `FfiInvalidInput` when the tags differ or name no scheme,
  /// `InvalidSignature` when Ietf refuses the identity the sum reaches, or
  /// fails as [`Bls12Signature::aggregate`] does.
  pub(crate) fn aggregate(sigs: &[Self]) -> Result<Self, Status> {
    dispatch!(Scheme::of_list(sigs.iter().map(Self::tag))?, S => {
      let all = parse_all(sigs, Self::parse::<S>)?;
      let refs: Vec<&Bls12Signature<S>> = all.iter().collect();
      Self::checked(&Bls12Signature::aggregate(&refs)?)
    })
  }

  /// Evaluates the polynomial with coefficients `sigs` at `id`.
  ///
  /// # Errors
  ///
  /// Returns `FfiInvalidInput` when the tags differ or name no scheme,
  /// `InvalidSignature` when Ietf refuses the identity the share reaches, or
  /// fails as [`Bls12Signature::derive_share`] does.
  pub(crate) fn share(sigs: &[Self], id: &ShareId) -> Result<Self, Status> {
    dispatch!(Scheme::of_list(sigs.iter().map(Self::tag))?, S => {
      let all = parse_all(sigs, Self::parse::<S>)?;
      let refs: Vec<&Bls12Signature<S>> = all.iter().collect();
      Self::checked(&Bls12Signature::derive_share(&refs, &id.to_pkc())?)
    })
  }

  /// Interpolates the shares `sigs`, paired with `ids`, back to the master
  /// signature.
  ///
  /// # Errors
  ///
  /// Returns `FfiInvalidInput` when the tags differ or name no scheme, or
  /// fails as [`Bls12Signature::recover_shares`] does.
  pub(crate) fn recover(sigs: &[Self], ids: &[ShareId]) -> Result<Self, Status> {
    dispatch!(Scheme::of_list(sigs.iter().map(Self::tag))?, S => {
      let shares = sigs
        .iter()
        .zip(ids)
        .map(|(sig, id)| Ok(Bls12SigShare::new(id.to_pkc(), sig.parse::<S>()?)))
        .collect::<Result<Vec<_>, Status>>()?;
      let refs: Vec<&Bls12SigShare<S>> = shares.iter().collect();
      Ok(Self::new(&Bls12Signature::recover_shares(&refs)?))
    })
  }

  /// Verifies the signature aggregates one signature per key in `pks`, each
  /// over the message at that key's index, under the rules every value shares.
  ///
  /// # Errors
  ///
  /// Returns `FfiInvalidInput` when the tags differ or name no scheme,
  /// `InvalidPublicKey` or `InvalidSignature` when a value does not decode, or
  /// fails as [`Rules::verify_aggregate`] does.
  pub(crate) fn verify_aggregate(&self, pks: &[PublicKey], msgs: &[&[u8]]) -> Result<(), Status> {
    let tags = pks.iter().map(PublicKey::tag).chain([self.scheme]);
    dispatch!(Scheme::of_list(tags)?, S => {
      let keys = parse_all(pks, PublicKey::parse::<S>)?;
      let refs: Vec<&Bls12PublicKey<S>> = keys.iter().collect();
      S::verify_aggregate(&self.parse::<S>()?, msgs, &refs)
    })
  }

  /// As [`Self::verify_aggregate`], under the rules no value's tag names.
  ///
  /// # Errors
  ///
  /// Returns `FfiInvalidInput` when the tags differ or name no scheme,
  /// `InvalidPublicKey` or `InvalidSignature` when a value does not decode or
  /// convert, or fails as [`Rules::verify_aggregate`] does.
  pub(crate) fn verify_aggregate_as(&self, pks: &[PublicKey], msgs: &[&[u8]]) -> Result<(), Status> {
    let tags = pks.iter().map(PublicKey::tag).chain([self.scheme]);
    dispatch_as!(Scheme::of_list(tags)?, S, R => {
      let keys = pks
        .iter()
        .map(|pk| Ok(pk.parse::<S>()?.to_scheme::<R>()?))
        .collect::<Result<Vec<_>, Status>>()?;
      let refs: Vec<&Bls12PublicKey<R>> = keys.iter().collect();
      R::verify_aggregate(&self.parse::<S>()?.to_scheme::<R>()?, msgs, &refs)
    })
  }
}
