//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Public keys and the operations they start.

use crate::error::Status;
use crate::scheme::{dispatch, dispatch_as, Rules, Scheme};
use crate::signature::Signature;

use dash_pkc::bls::{BlsPublicKey, BLS_PK_LEN};

/// A public key and its scheme tag, laid out as `dashpkc_bls_pk`.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[repr(C)]
pub struct PublicKey {
  bytes: [u8; BLS_PK_LEN],
  scheme: i32,
}

impl PublicKey {
  pub(crate) fn new<S: Rules>(pk: &BlsPublicKey<S>) -> Self {
    Self {
      bytes: pk.to_bytes(),
      scheme: S::SCHEME.tag(),
    }
  }

  /// Decodes the key bytes under `S`.
  ///
  /// # Errors
  ///
  /// Fails as [`BlsPublicKey::from_bytes`] does.
  pub(crate) fn parse<S: Rules>(&self) -> Result<BlsPublicKey<S>, Status> {
    Ok(BlsPublicKey::from_bytes(&self.bytes)?)
  }

  /// Parses `bytes` under `scheme`.
  ///
  /// # Errors
  ///
  /// Returns `FfiInvalidInput` when `scheme` names no scheme, or fails as
  /// [`BlsPublicKey::from_bytes`] does.
  pub(crate) fn from_bytes(scheme: i32, bytes: &[u8; BLS_PK_LEN]) -> Result<Self, Status> {
    dispatch!(Scheme::try_from(scheme)?, S => Ok(Self::new(&BlsPublicKey::<S>::from_bytes(bytes)?)))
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
  use crate::error::Status;
  use crate::scheme::Scheme;
  use crate::secret::SecretKey;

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
  }
}
