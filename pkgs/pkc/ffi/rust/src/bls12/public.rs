//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Public keys and the operations they start.

use crate::bls::id::ShareId;
use crate::bls::scheme::{dispatch, dispatch_as, parse_all, Identity, Rules, Scheme};
use crate::bls12::signature::Signature;
use crate::prelude::*;
use crate::status::Status;

use dash_pkc::bls12::{Bls12PkShare, Bls12PublicKey, BLS12_PK_LEN};

/// A public key and its scheme tag, laid out as `dashpkc_bls12_pk`.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[repr(C)]
pub struct PublicKey {
  bytes: [u8; BLS12_PK_LEN],
  scheme: i32,
}

impl PublicKey {
  pub(crate) fn new<S: Rules>(pk: &Bls12PublicKey<S>) -> Self {
    Self {
      bytes: pk.to_bytes(),
      scheme: S::SCHEME.tag(),
    }
  }

  /// Wraps `pk`, refusing the identity where the rules of `S` refuse it.
  ///
  /// # Errors
  ///
  /// Returns `InvalidPublicKey` when `pk` is the identity and the rules of `S`
  /// refuse it.
  fn checked<S: Rules>(pk: &Bls12PublicKey<S>) -> Result<Self, Status> {
    let out = Self::new(pk);
    if S::IDENTITY == Identity::Refused {
      // Every value but the identity parses back.
      out.parse::<S>()?;
    }
    Ok(out)
  }

  /// Decodes the key bytes under `S`.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls12PublicKey::from_bytes`] does.
  pub(crate) fn parse<S: Rules>(&self) -> Result<Bls12PublicKey<S>, Status> {
    Ok(Bls12PublicKey::from_bytes(&self.bytes)?)
  }

  pub(crate) const fn tag(&self) -> i32 {
    self.scheme
  }

  /// Parses `bytes` under `scheme`.
  ///
  /// # Errors
  ///
  /// Returns `FfiInvalidInput` when `scheme` names no scheme, or fails as
  /// [`Bls12PublicKey::from_bytes`] does.
  pub(crate) fn from_bytes(scheme: i32, bytes: &[u8; BLS12_PK_LEN]) -> Result<Self, Status> {
    dispatch!(Scheme::try_from(scheme)?, S => Ok(Self::new(&Bls12PublicKey::<S>::from_bytes(bytes)?)))
  }

  /// Sums public keys of one scheme.
  ///
  /// # Errors
  ///
  /// Returns `FfiInvalidInput` when the tags differ or name no scheme,
  /// `InvalidPublicKey` when Ietf refuses the identity the sum reaches, or
  /// fails as [`Bls12PublicKey::aggregate`] does.
  pub(crate) fn aggregate(pks: &[Self]) -> Result<Self, Status> {
    dispatch!(Scheme::of_list(pks.iter().map(Self::tag))?, S => {
      let keys = parse_all(pks, Self::parse::<S>)?;
      let refs: Vec<&Bls12PublicKey<S>> = keys.iter().collect();
      Self::checked(&Bls12PublicKey::aggregate(&refs)?)
    })
  }

  /// Evaluates the polynomial with coefficients `pks` at `id`.
  ///
  /// # Errors
  ///
  /// Returns `FfiInvalidInput` when the tags differ or name no scheme,
  /// `InvalidPublicKey` when Ietf refuses the identity the share reaches, or
  /// fails as [`Bls12PublicKey::derive_share`] does.
  pub(crate) fn share(pks: &[Self], id: &ShareId) -> Result<Self, Status> {
    dispatch!(Scheme::of_list(pks.iter().map(Self::tag))?, S => {
      let keys = parse_all(pks, Self::parse::<S>)?;
      let refs: Vec<&Bls12PublicKey<S>> = keys.iter().collect();
      Self::checked(&Bls12PublicKey::derive_share(&refs, &id.to_pkc())?)
    })
  }

  /// Interpolates the shares `pks`, paired with `ids`, to the master key.
  ///
  /// # Errors
  ///
  /// Returns `FfiInvalidInput` when the tags differ or name no scheme, or
  /// fails as [`Bls12PublicKey::recover_shares`] does.
  pub(crate) fn recover(pks: &[Self], ids: &[ShareId]) -> Result<Self, Status> {
    dispatch!(Scheme::of_list(pks.iter().map(Self::tag))?, S => {
      let shares = pks
        .iter()
        .zip(ids)
        .map(|(pk, id)| Ok(Bls12PkShare::new(id.to_pkc(), pk.parse::<S>()?)))
        .collect::<Result<Vec<_>, Status>>()?;
      let refs: Vec<&Bls12PkShare<S>> = shares.iter().collect();
      Ok(Self::new(&Bls12PublicKey::recover_shares(&refs)?))
    })
  }

  /// Verifies `sig` over `msg` under the rules of the scheme both share.
  ///
  /// # Errors
  ///
  /// Returns `FfiInvalidInput` when the tags differ or name no scheme,
  /// `InvalidPublicKey` or `InvalidSignature` when a value does not decode, or
  /// fails as [`Rules::verify`] does.
  pub(crate) fn verify(&self, msg: &[u8], sig: &Signature) -> Result<(), Status> {
    dispatch!(Scheme::of_list([self.scheme, sig.tag()])?, S => {
      S::verify(&self.parse::<S>()?, msg, &sig.parse::<S>()?)
    })
  }

  /// Verifies `sig` over `msg` under the rules of the scheme neither carries.
  ///
  /// # Errors
  ///
  /// Returns `FfiInvalidInput` when the tags differ or name no scheme,
  /// `InvalidPublicKey` or `InvalidSignature` when a value does not decode or
  /// convert, or fails as [`Rules::verify`] does.
  pub(crate) fn verify_as(&self, msg: &[u8], sig: &Signature) -> Result<(), Status> {
    dispatch_as!(Scheme::of_list([self.scheme, sig.tag()])?, S, R => {
      let pk = self.parse::<S>()?.to_scheme::<R>()?;
      R::verify(&pk, msg, &sig.parse::<S>()?.to_scheme::<R>()?)
    })
  }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::PublicKey;
  use crate::bls::scheme::{Rules, Scheme};
  use crate::bls12::secret::SecretKey;
  use crate::bls12::signature::Signature;
  use crate::status::Status;

  use dash_pkc::bls::{BlsScChia, BlsScIetf};
  use dash_pkc::bls12::{Bls12PublicKey, Bls12SecretKey, Bls12Signature, BLS12_PK_LEN, BLS12_SIG_LEN};
  use rstest::rstest;

  const BASIC: i32 = Scheme::Basic.tag();
  const LEGACY: i32 = Scheme::Legacy.tag();

  /// `verify` applies the rules the tag names and `verify_as` the rules it does
  /// not, each refusing what its counterpart accepts.
  #[rstest]
  #[case::basic(BASIC)]
  #[case::legacy(LEGACY)]
  fn verify_applies_the_tag_and_verify_as_its_counterpart(#[case] tag: i32) {
    let sk = SecretKey::from_seed(tag, &[7u8; 32]).unwrap();
    let pk = sk.to_pk().unwrap();
    let msg = [9u8; 32];
    let own = sk.sign(&msg).unwrap();
    let other = sk.sign_as(&msg).unwrap();

    assert_eq!(pk.verify(&msg, &own), Ok(()));
    assert_eq!(pk.verify_as(&msg, &other), Ok(()));
    assert_eq!(pk.verify(&msg, &other), Err(Status::VerifyFailed));
    assert_eq!(pk.verify_as(&msg, &own), Err(Status::VerifyFailed));

    let agg = Signature::aggregate(&[own, sk.sign(&[8u8; 32]).unwrap()]).unwrap();
    let pks = [pk.clone(), pk];
    let msgs: [&[u8]; 2] = [&msg, &[8u8; 32]];
    assert_eq!(agg.verify_aggregate(&pks, &msgs), Ok(()));
    assert_eq!(agg.verify_aggregate_as(&pks, &msgs), Err(Status::VerifyFailed));

    let agg = Signature::aggregate(&[other, sk.sign_as(&[8u8; 32]).unwrap()]).unwrap();
    assert_eq!(agg.verify_aggregate_as(&pks, &msgs), Ok(()));
    assert_eq!(agg.verify_aggregate(&pks, &msgs), Err(Status::VerifyFailed));
  }

  /// A key and a signature, each beside its negation, which sum to the
  /// identity.
  fn cancelling_pairs<S: Rules>() -> ([Bls12PublicKey<S>; 2], [Bls12Signature<S>; 2]) {
    let sk = Bls12SecretKey::<S>::from_ikm(&[7u8; 32]).unwrap();
    let neg = sk.negate().unwrap();
    let sigs = [sk.sign_digest(&[9u8; 32]), neg.sign_digest(&[9u8; 32])];
    ([sk.public_key(), neg.public_key()], sigs)
  }

  /// Ietf refuses the identity a sum reaches.
  #[rstest]
  fn ietf_cancelling_sums_are_refused() {
    let (pks, sigs) = cancelling_pairs::<BlsScIetf>();
    assert_eq!(
      PublicKey::aggregate(&pks.map(|pk| PublicKey::new(&pk))),
      Err(Status::InvalidPublicKey)
    );
    assert_eq!(
      Signature::aggregate(&sigs.map(|sig| Signature::new(&sig))),
      Err(Status::InvalidSignature)
    );
  }

  /// Chia returns the identity a sum reaches, encoded as the infinity marker.
  #[rstest]
  fn chia_cancelling_sums_return_identity() {
    let (pks, sigs) = cancelling_pairs::<BlsScChia>();
    let pk_sum = Bls12PublicKey::aggregate(&[&pks[0], &pks[1]]).unwrap();
    let sig_sum = Bls12Signature::aggregate(&[&sigs[0], &sigs[1]]).unwrap();
    let mut pk_identity = [0u8; BLS12_PK_LEN];
    pk_identity[0] = 0xc0;
    let mut sig_identity = [0u8; BLS12_SIG_LEN];
    sig_identity[0] = 0xc0;
    assert_eq!(pk_sum.to_bytes(), pk_identity);
    assert_eq!(sig_sum.to_bytes(), sig_identity);
    assert_eq!(
      PublicKey::aggregate(&pks.map(|pk| PublicKey::new(&pk))),
      Ok(PublicKey::new(&pk_sum))
    );
    assert_eq!(
      Signature::aggregate(&sigs.map(|sig| Signature::new(&sig))),
      Ok(Signature::new(&sig_sum))
    );
  }

  /// Values of two schemes in one call are a C caller's error.
  #[rstest]
  fn mixed_tags_are_refused() {
    let basic = SecretKey::from_seed(BASIC, &[7u8; 32]).unwrap();
    let legacy = SecretKey::from_seed(LEGACY, &[7u8; 32]).unwrap();
    let msg = [9u8; 32];
    let pk: PublicKey = basic.to_pk().unwrap();

    assert_eq!(
      pk.verify(&msg, &legacy.sign(&msg).unwrap()),
      Err(Status::FfiInvalidInput)
    );
    assert_eq!(
      pk.verify_as(&msg, &legacy.sign(&msg).unwrap()),
      Err(Status::FfiInvalidInput)
    );
    let pks = [pk, legacy.to_pk().unwrap()];
    assert_eq!(PublicKey::aggregate(&pks).unwrap_err(), Status::FfiInvalidInput);
  }
}
