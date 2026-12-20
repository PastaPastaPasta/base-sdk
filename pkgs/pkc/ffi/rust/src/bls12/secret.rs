//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Secret keys and the operations they start.

use crate::bls::id::ShareId;
use crate::bls::scheme::{dispatch, dispatch_as, parse_all, Rules, Scheme};
use crate::bls12::public::PublicKey;
use crate::bls12::signature::Signature;
use crate::prelude::*;
use crate::status::Status;

use dash_pkc::bls12::{Bls12SecretKey, Bls12SkShare, Fr, BLS12_SK_LEN};
use zeroize::{Zeroize, ZeroizeOnDrop};

use core::fmt;

/// A secret key and its scheme tag, laid out as `dashpkc_bls12_sk` and wiped on
/// drop.
#[derive(Clone)]
#[repr(C)]
pub struct SecretKey {
  bytes: [u8; BLS12_SK_LEN],
  scheme: i32,
}

impl SecretKey {
  fn new<S: Rules>(sk: &Bls12SecretKey<S>) -> Self {
    Self {
      bytes: *sk.to_bytes(),
      scheme: S::SCHEME.tag(),
    }
  }

  /// Decodes the key bytes under `S`.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls12SecretKey::from_bytes`] does.
  fn parse<S: Rules>(&self) -> Result<Bls12SecretKey<S>, Status> {
    Ok(Bls12SecretKey::from_bytes(&self.bytes)?)
  }

  /// Reads the scheme tag.
  ///
  /// # Errors
  ///
  /// Returns `FfiInvalidInput` when the tag names no scheme.
  fn scheme(&self) -> Result<Scheme, Status> {
    Scheme::try_from(self.scheme)
  }

  /// Parses `bytes` under `scheme`, reducing them first with `mod_order`.
  ///
  /// # Errors
  ///
  /// Returns `FfiInvalidInput` when `scheme` names no scheme, `ZeroScalar` when
  /// reduced bytes are zero, or `InvalidSecretKey` when unreduced bytes are
  /// not a nonzero scalar below the group order.
  pub(crate) fn from_bytes(scheme: i32, bytes: &[u8; BLS12_SK_LEN], mod_order: bool) -> Result<Self, Status> {
    dispatch!(Scheme::try_from(scheme)?, S => {
      let sk = if mod_order {
        Bls12SecretKey::<S>::try_from(Fr::from_bendian_reduce(bytes)?)?
      } else {
        Bls12SecretKey::<S>::from_bytes(bytes)?
      };
      Ok(Self::new(&sk))
    })
  }

  /// Derives a key under `scheme` from the keying material `seed`.
  ///
  /// # Errors
  ///
  /// Returns `FfiInvalidInput` when `scheme` names no scheme, or fails as
  /// [`Bls12SecretKey::from_ikm`] does.
  pub(crate) fn from_seed(scheme: i32, seed: &[u8]) -> Result<Self, Status> {
    dispatch!(Scheme::try_from(scheme)?, S => Ok(Self::new(&Bls12SecretKey::<S>::from_ikm(seed)?)))
  }

  /// Derives the public key under the key's scheme.
  ///
  /// # Errors
  ///
  /// Returns `FfiInvalidInput` when the tag names no scheme, or fails as
  /// [`Bls12SecretKey::from_bytes`] does.
  pub(crate) fn to_pk(&self) -> Result<PublicKey, Status> {
    dispatch!(self.scheme()?, S => Ok(PublicKey::new(&self.parse::<S>()?.public_key())))
  }

  /// Sums keys of one scheme.
  ///
  /// # Errors
  ///
  /// Returns `FfiInvalidInput` when the tags differ or name no scheme, or
  /// fails as [`Bls12SecretKey::aggregate`] does.
  pub(crate) fn aggregate(sks: &[Self]) -> Result<Self, Status> {
    dispatch!(Scheme::of_list(sks.iter().map(|sk| sk.scheme))?, S => {
      let keys = parse_all(sks, Self::parse::<S>)?;
      let refs: Vec<&Bls12SecretKey<S>> = keys.iter().collect();
      Ok(Self::new(&Bls12SecretKey::aggregate(&refs)?))
    })
  }

  /// Evaluates the polynomial with coefficients `sks` at `id`.
  ///
  /// # Errors
  ///
  /// Returns `FfiInvalidInput` when the tags differ or name no scheme, or
  /// fails as [`Bls12SecretKey::derive_share`] does.
  pub(crate) fn share(sks: &[Self], id: &ShareId) -> Result<Self, Status> {
    dispatch!(Scheme::of_list(sks.iter().map(|sk| sk.scheme))?, S => {
      let keys = parse_all(sks, Self::parse::<S>)?;
      let refs: Vec<&Bls12SecretKey<S>> = keys.iter().collect();
      Ok(Self::new(&Bls12SecretKey::derive_share(&refs, &id.to_pkc())?))
    })
  }

  /// Interpolates the shares `sks`, paired with `ids`, back to the master key.
  ///
  /// # Errors
  ///
  /// Returns `FfiInvalidInput` when the tags differ or name no scheme, or
  /// fails as [`Bls12SecretKey::recover_shares`] does.
  pub(crate) fn recover(sks: &[Self], ids: &[ShareId]) -> Result<Self, Status> {
    dispatch!(Scheme::of_list(sks.iter().map(|sk| sk.scheme))?, S => {
      let shares = sks
        .iter()
        .zip(ids)
        .map(|(sk, id)| Ok(Bls12SkShare::new(id.to_pkc(), sk.parse::<S>()?)))
        .collect::<Result<Vec<_>, Status>>()?;
      let refs: Vec<&Bls12SkShare<S>> = shares.iter().collect();
      Ok(Self::new(&Bls12SecretKey::recover_shares(&refs)?))
    })
  }

  /// Signs `msg` under the rules of the key's scheme.
  ///
  /// # Errors
  ///
  /// Returns `FfiInvalidInput` when the tag names no scheme, `InvalidSecretKey`
  /// when the key does not decode, or fails as [`Rules::sign`] does.
  pub(crate) fn sign(&self, msg: &[u8]) -> Result<Signature, Status> {
    dispatch!(self.scheme()?, S => Ok(Signature::new(&S::sign(&self.parse::<S>()?, msg)?)))
  }

  /// Signs `msg` under the rules of the scheme the key does not carry, encoding
  /// the signature under the key's own.
  ///
  /// # Errors
  ///
  /// Returns `FfiInvalidInput` when the tag names no scheme, `InvalidSecretKey`
  /// or `InvalidSignature` when a value does not decode or convert, or fails as
  /// [`Rules::sign`] does.
  pub(crate) fn sign_as(&self, msg: &[u8]) -> Result<Signature, Status> {
    dispatch_as!(self.scheme()?, S, R => {
      let sig = R::sign(&self.parse::<S>()?.to_scheme::<R>()?, msg)?;
      Ok(Signature::new(&sig.to_scheme::<S>()?))
    })
  }
}

impl Drop for SecretKey {
  fn drop(&mut self) {
    self.zeroize();
  }
}

impl fmt::Debug for SecretKey {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("SecretKey")
      .field("scheme", &self.scheme)
      .finish_non_exhaustive()
  }
}

impl Zeroize for SecretKey {
  fn zeroize(&mut self) {
    self.bytes.zeroize();
  }
}

impl ZeroizeOnDrop for SecretKey {}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::SecretKey;
  use crate::bls::scheme::Scheme;
  use crate::bls12::signature::Signature;
  use crate::status::Status;

  use dash_dev::arr_from_hex;
  use dash_pkc::bls::{BlsScChia, BlsScIetf};
  use rstest::rstest;

  const BASIC: i32 = Scheme::Basic.tag();
  const LEGACY: i32 = Scheme::Legacy.tag();

  // The key, digest and signature come from the dash-pkc `bls12_sign` corpus.
  const SK: &str = "0101010101010101010101010101010101010101010101010101010101010101";
  const DIGEST: &str = "289e5175e02c788c2d442cfe81d6be0533d8c13e253ef763fda45d37accfe4d4";
  const LEGACY_SIG: &str = concat!(
    "02ab1387adee346db5ca7e6a23e678434b4aeeec3a44c2b59655585d405129bb",
    "2400557563382e8d848e10637de833ba13dd038f6de21ea5af9d66a2ed900cba",
    "9f55729c084d17ec701919d41b0f229558ed2f2ad683f54bef5a5f0334149ddc",
  );

  #[rstest]
  fn legacy_key_signs_the_corpus_vector() {
    let sk = SecretKey::from_bytes(LEGACY, &arr_from_hex(SK), false).unwrap();
    let sig = sk.sign(&arr_from_hex::<32>(DIGEST)).unwrap();
    assert_eq!(sig, Signature::from_bytes(LEGACY, &arr_from_hex(LEGACY_SIG)).unwrap());
  }

  /// `sign_as` on a basic key makes the point a legacy key signs, kept in the
  /// basic encoding.
  #[rstest]
  fn sign_as_signs_under_counterpart_rules_in_its_own_encoding() {
    let digest: [u8; 32] = arr_from_hex(DIGEST);
    let legacy = SecretKey::from_bytes(LEGACY, &arr_from_hex(SK), false)
      .unwrap()
      .sign(&digest)
      .unwrap();
    let basic = SecretKey::from_bytes(BASIC, &arr_from_hex(SK), false)
      .unwrap()
      .sign_as(&digest)
      .unwrap();

    assert_eq!(basic.tag(), BASIC);
    let point = basic.parse::<BlsScIetf>().unwrap().to_scheme::<BlsScChia>().unwrap();
    assert_eq!(point, legacy.parse::<BlsScChia>().unwrap());
  }

  /// Legacy rules take a 32-byte digest only, a length C callers can get wrong.
  #[rstest]
  fn legacy_rules_refuse_other_lengths() {
    let sk = SecretKey::from_bytes(LEGACY, &arr_from_hex(SK), false).unwrap();
    assert_eq!(sk.sign(&[0u8; 31]).unwrap_err(), Status::FfiInvalidInput);
  }
}
