//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! BLS24-509 secret key.

use super::error::Bls24Error;
use super::public_ops::Bls24PublicKey;
use super::sig_ops::Bls24Signature;
use super::stack::wiped;
use super::{Bls24SkBytes, BLS24_SK_LEN};
use crate::dh::Bls24Shared;

use bells::p509::{B24509Scalar, B24509SecretKey};
#[cfg(feature = "codec")]
use dash_num::Hash256;
#[cfg(feature = "codec")]
use dash_types::dlgt_scodec;
#[cfg(feature = "codec")]
use dash_types::type_id::TypeId;
use dash_types::{qtypestr, type_cvrt};
use ff::Field;
use rand_core::CryptoRng;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use core::fmt::{Debug, Formatter, Result as FmtResult};

/// A BLS24-509 secret key (52-byte scalar).
#[cfg_attr(feature = "codec", derive(TypeId))]
#[derive(Clone)]
pub struct Bls24SecretKey(pub(crate) B24509SecretKey);

#[cfg(feature = "codec")]
dlgt_scodec!(Bls24SecretKey => Bls24SkBytes, Hash256, Bls24Error, BLS24_SK_LEN);

impl Bls24SecretKey {
  /// Derive a secret key from input keying material (>= 32 bytes) by KeyGen
  /// under its default salt.
  ///
  /// # Errors
  ///
  /// Returns `InvalidKeyMaterial` when `ikm` is shorter than 32 bytes.
  pub fn from_ikm(ikm: &[u8]) -> Result<Self, Bls24Error> {
    B24509SecretKey::key_gen(ikm, None, &[])
      .map(Self)
      .map_err(|_| Bls24Error::InvalidKeyMaterial)
  }

  /// Generate a new random secret key.
  ///
  /// Draws the key material and hands it to [`from_ikm`](Self::from_ikm).
  pub fn generate(rng: &mut impl CryptoRng) -> Self {
    loop {
      let mut ikm = Zeroizing::new([0u8; 32]);
      rng.fill_bytes(&mut *ikm);

      if let Ok(key) = Self::from_ikm(&*ikm) {
        return key;
      }
    }
  }

  /// Parse from a 52-byte big-endian scalar.
  ///
  /// # Errors
  ///
  /// Returns `InvalidSecretKey` when the bytes are zero or not below the
  /// group order.
  pub fn from_bytes(bytes: &[u8; BLS24_SK_LEN]) -> Result<Self, Bls24Error> {
    B24509SecretKey::from_bytes(bytes)
      .map(Self)
      .map_err(|_| Bls24Error::InvalidSecretKey)
  }

  /// Serialize to 52 bytes, wiped when the returned value drops.
  pub fn to_bytes(&self) -> Zeroizing<[u8; BLS24_SK_LEN]> {
    let mut out = Zeroizing::new([0u8; BLS24_SK_LEN]);
    out.copy_from_slice(self.0.to_bytes().as_ref());
    out
  }

  /// The secret scalar.
  ///
  /// # Errors
  ///
  /// Returns `InvalidSecretKey` when the scalar is zero, which only a
  /// zeroized key holds.
  pub(super) fn live_scalar(&self) -> Result<&B24509Scalar, Bls24Error> {
    let scalar = self.0.as_scalar();
    if bool::from(scalar.is_zero()) {
      return Err(Bls24Error::InvalidSecretKey);
    }
    Ok(scalar)
  }

  /// Derive the corresponding public key.
  pub fn public_key(&self) -> Bls24PublicKey {
    Bls24PublicKey(self.0.public_key())
  }

  /// Whether `pubkey` is this key's public counterpart.
  pub fn verify_pubkey(&self, pubkey: &Bls24PublicKey) -> bool {
    self.public_key() == *pubkey
  }

  /// Sign a 32-byte hashed message.
  pub fn sign_digest(&self, digest: &[u8; 32]) -> Bls24Signature {
    self.sign_message(digest)
  }

  /// Sign an arbitrary-length message, hashed to the curve.
  pub fn sign_message(&self, msg: &[u8]) -> Bls24Signature {
    Bls24Signature(self.0.sign(msg))
  }

  /// Compute a DH shared key, `self * peer_pk`.
  ///
  /// # Errors
  ///
  /// Returns `InvalidSecretKey` when this key was zeroized.
  pub fn dh_exchange(&self, peer_pk: &Bls24PublicKey) -> Result<Bls24Shared, Bls24Error> {
    wiped(|| {
      let point = peer_pk.0.as_point().times(self.0.as_scalar());
      (!point.is_infinity()).then(|| Bls24Shared::from_bytes(point.encode().into()))
    })
    .ok_or(Bls24Error::InvalidSecretKey)
  }
}

impl Drop for Bls24SecretKey {
  fn drop(&mut self) {
    self.zeroize();
  }
}

impl Debug for Bls24SecretKey {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    qtypestr(f, core::any::type_name::<Self>())?;
    f.write_str("(..)")
  }
}

impl Eq for Bls24SecretKey {}

impl PartialEq for Bls24SecretKey {
  fn eq(&self, other: &Self) -> bool {
    self.0.ct_eq(&other.0).into()
  }
}

impl Zeroize for Bls24SecretKey {
  fn zeroize(&mut self) {
    self.0.zeroize();
  }
}

impl ZeroizeOnDrop for Bls24SecretKey {}

type_cvrt!(From<Bls24SecretKey> for Bls24SkBytes, |sk| {
  Self::from_bytes(*sk.to_bytes())
});

type_cvrt!(TryFrom<Bls24SkBytes> for Bls24SecretKey, Bls24Error, |bytes| {
  Self::from_bytes(bytes.as_bytes())
});

type_cvrt!(From<Bls24SecretKey> for Zeroizing<B24509Scalar>, |sk| {
  Zeroizing::new(*sk.0.as_scalar())
});

type_cvrt!(TryFrom<B24509Scalar> for Bls24SecretKey, Bls24Error, |scalar| {
  B24509SecretKey::from_scalar(scalar)
    .map(Self)
    .map_err(|_| Bls24Error::InvalidSecretKey)
});

impl Bls24SkBytes {
  /// Validates the bytes as a secret key.
  ///
  /// # Errors
  ///
  /// Returns `InvalidSecretKey` when the bytes are not a valid scalar.
  pub fn to(&self) -> Result<Bls24SecretKey, Bls24Error> {
    Bls24SecretKey::try_from(self)
  }

  /// Whether the bytes decode to a secret key that re-encodes to them.
  ///
  /// Null bytes pass, so pair with [`is_null`](Self::is_null) to require a key.
  pub fn is_canonical(&self) -> bool {
    self.is_null() || self.to().is_ok()
  }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::prelude::*;
  use crate::tests::bls24::{order_plus, small_scalar, SEEDS};

  use dash_dev::rng::SeededRng;
  use ff::Field;
  use hex_conservative::hex;
  use rstest::rstest;

  /// Null bytes are canonical but name no key, so only `is_canonical` takes
  /// them.
  #[rstest]
  #[case::zero([0; BLS24_SK_LEN], false)]
  #[case::one(small_scalar(1), true)]
  #[case::order_minus_one(order_plus(-1), true)]
  #[case::order(order_plus(0), false)]
  #[case::order_plus_one(order_plus(1), false)]
  #[case::max([0xFF; BLS24_SK_LEN], false)]
  fn sk_bytes_parse_iff_nonzero_below_order(#[case] bytes: [u8; BLS24_SK_LEN], #[case] valid: bool) {
    let wrapped = Bls24SkBytes::from_bytes(bytes);
    assert_eq!(wrapped.is_canonical(), valid || wrapped.is_null());
    assert_eq!(wrapped.to().ok().map(|sk| *sk.to_bytes()), valid.then_some(bytes));
    assert_eq!(
      Bls24SecretKey::from_bytes(&bytes).err(),
      (!valid).then_some(Bls24Error::InvalidSecretKey)
    );
  }

  /// KeyGen of `SEEDS[0]`, pinned so that key derivation cannot drift.
  const SK0: [u8; BLS24_SK_LEN] =
    hex!("00d0929e27fac8cd9888699dc7de1b54f719f5a449b7c72f3afa728add7b2d6c758497d69407778080c60ac82eac90cf22128366");

  #[rstest]
  #[case::short(&SEEDS[0][..31], Err(Bls24Error::InvalidKeyMaterial))]
  #[case::minimum(&SEEDS[0], Ok(SK0))]
  fn from_ikm_needs_32_bytes(#[case] ikm: &[u8], #[case] expected: Result<[u8; BLS24_SK_LEN], Bls24Error>) {
    assert_eq!(Bls24SecretKey::from_ikm(ikm).map(|sk| *sk.to_bytes()), expected);
  }

  #[rstest]
  fn keys_pair_with_their_public_keys() {
    let sk = Bls24SecretKey::from_ikm(&SEEDS[0]).unwrap();
    let other = Bls24SecretKey::generate(&mut SeededRng(1));
    assert!(sk.verify_pubkey(&sk.public_key()));
    assert!(!sk.verify_pubkey(&other.public_key()));
    assert_eq!(Bls24SkBytes::from(sk.clone()).to().unwrap(), sk);
  }

  #[rstest]
  fn sk_converts_iff_nonzero_scalar() {
    let sk = Bls24SecretKey::from_ikm(&SEEDS[0]).unwrap();
    let scalar = Zeroizing::<B24509Scalar>::from(&sk);
    assert_eq!(Bls24SecretKey::try_from(&*scalar), Ok(sk));
    assert_eq!(
      Bls24SecretKey::try_from(B24509Scalar::ZERO),
      Err(Bls24Error::InvalidSecretKey)
    );
  }

  #[rstest]
  fn sk_redacts_and_wipes() {
    let mut sk = Bls24SecretKey::from_ikm(&SEEDS[0]).unwrap();
    assert!(format!("{sk:?}").ends_with("(..)"));
    sk.zeroize();
    assert_eq!(*sk.to_bytes(), [0; BLS24_SK_LEN]);
  }

  #[rstest]
  fn dh_exchange_agrees_between_peers_only() {
    let [a, b, c] = SEEDS.map(|seed| Bls24SecretKey::from_ikm(&seed).unwrap());
    let shared = a.dh_exchange(&b.public_key()).unwrap();
    assert_eq!(shared, b.dh_exchange(&a.public_key()).unwrap());
    assert_ne!(shared, a.dh_exchange(&c.public_key()).unwrap());
  }

  #[rstest]
  fn dh_exchange_refuses_a_zeroized_key() {
    let mut sk = Bls24SecretKey::from_ikm(&SEEDS[0]).unwrap();
    let peer = Bls24SecretKey::from_ikm(&SEEDS[1]).unwrap().public_key();
    sk.zeroize();
    assert_eq!(sk.dh_exchange(&peer).err(), Some(Bls24Error::InvalidSecretKey));
  }
}
