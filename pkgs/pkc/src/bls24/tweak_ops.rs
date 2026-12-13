//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Tweaks and negation of BLS24-509 keys.

use super::error::Bls24Error;
use super::public_ops::Bls24PublicKey;
use super::secret_ops::Bls24SecretKey;
use super::stack::wiped;
use super::BLS24_SK_LEN;

use bells::p509::{B24509PublicKey, B24509Scalar, B24509SecretKey, B24509G2};
use ff::PrimeField;
use zeroize::{Zeroize, Zeroizing};

use core::ops::{AddAssign, MulAssign};

impl Bls24SecretKey {
  /// Add `tweak` to the secret scalar, modulo the group order.
  ///
  /// # Errors
  ///
  /// Returns `InvalidSecretKey` when this key was zeroized, or `InvalidTweak`
  /// when `tweak` is not below the group order or the sum is zero. A zero sum
  /// means the tweak is this scalar's additive inverse, so whoever chose the
  /// tweak already knows the key.
  pub fn add_tweak(&self, tweak: &[u8; BLS24_SK_LEN]) -> Result<Self, Bls24Error> {
    let scalar = self.live_scalar()?;
    let tweak = tweak_scalar(tweak)?;
    wiped(|| {
      let mut sum = Zeroizing::new(*scalar);
      sum.add_assign(&*tweak);
      B24509SecretKey::from_scalar(&sum)
    })
    .map(Self)
    .map_err(|_| Bls24Error::InvalidTweak)
  }

  /// Multiply the secret scalar by `tweak`, modulo the group order.
  ///
  /// # Errors
  ///
  /// Returns `InvalidSecretKey` when this key was zeroized, or `InvalidTweak`
  /// when `tweak` is not below the group order or is zero. The order is
  /// prime, so no other tweak can zero the product.
  pub fn mul_tweak(&self, tweak: &[u8; BLS24_SK_LEN]) -> Result<Self, Bls24Error> {
    let scalar = self.live_scalar()?;
    let tweak = tweak_scalar(tweak)?;
    wiped(|| {
      let mut product = Zeroizing::new(*scalar);
      product.mul_assign(&*tweak);
      B24509SecretKey::from_scalar(&product)
    })
    .map(Self)
    .map_err(|_| Bls24Error::InvalidTweak)
  }

  /// Negate the secret scalar, modulo the group order.
  ///
  /// # Errors
  ///
  /// Returns `InvalidSecretKey` when the scalar is zero, which only a zeroized
  /// key holds.
  pub fn negate(&self) -> Result<Self, Bls24Error> {
    wiped(|| B24509SecretKey::from_scalar(&Zeroizing::new(-*self.0.as_scalar())))
      .map(Self)
      .map_err(|_| Bls24Error::InvalidSecretKey)
  }
}

impl Bls24PublicKey {
  /// Add `tweak * G` to the point.
  ///
  /// # Errors
  ///
  /// Returns `InvalidTweak` when `tweak` is not below the group order or the
  /// sum is the point at infinity.
  pub fn add_tweak(&self, tweak: &[u8; BLS24_SK_LEN]) -> Result<Self, Bls24Error> {
    let tweak = tweak_scalar(tweak)?;
    tweaked(wiped(|| *self.0.as_point() + B24509G2::base_point().times(&tweak)))
  }

  /// Multiply the point by `tweak`.
  ///
  /// # Errors
  ///
  /// Returns `InvalidTweak` when `tweak` is not below the group order or the
  /// product is the point at infinity.
  pub fn mul_tweak(&self, tweak: &[u8; BLS24_SK_LEN]) -> Result<Self, Bls24Error> {
    let tweak = tweak_scalar(tweak)?;
    tweaked(wiped(|| self.0.as_point().times(&tweak)))
  }

  /// Negate the point.
  ///
  /// # Errors
  ///
  /// Never fails, as the key is already a point.
  pub fn negate(&self) -> Result<Self, Bls24Error> {
    Ok(Self(B24509PublicKey::from(-*self.0.as_point())))
  }
}

/// The key of a tweaked point, which the point at infinity is not.
fn tweaked(point: B24509G2) -> Result<Bls24PublicKey, Bls24Error> {
  if point.is_infinity() {
    Err(Bls24Error::InvalidTweak)
  } else {
    Ok(Bls24PublicKey(B24509PublicKey::from(point)))
  }
}

/// Parse a tweak as a scalar below the group order.
///
/// A tweak can be as secret as the key it moves, so its scalar is wiped on
/// drop, and its parsing and products run under [`wiped`].
fn tweak_scalar(tweak: &[u8; BLS24_SK_LEN]) -> Result<Zeroizing<B24509Scalar>, Bls24Error> {
  wiped(|| {
    let mut repr = <B24509Scalar as PrimeField>::Repr::default();
    repr.as_mut().copy_from_slice(tweak);
    let scalar = Option::from(B24509Scalar::from_repr(repr)).map(Zeroizing::new);
    repr.zeroize();
    scalar.ok_or(Bls24Error::InvalidTweak)
  })
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::tests::bls24::{negate_scalar, order_plus, small_scalar, SEEDS};

  use rstest::rstest;

  #[derive(Clone, Copy, Debug)]
  enum Tweak {
    Add,
    Mul,
  }

  fn tweak(
    sk: &Bls24SecretKey,
    op: Tweak,
    by: &[u8; BLS24_SK_LEN],
  ) -> (Result<Bls24SecretKey, Bls24Error>, Result<Bls24PublicKey, Bls24Error>) {
    let pk = sk.public_key();
    match op {
      Tweak::Add => (sk.add_tweak(by), pk.add_tweak(by)),
      Tweak::Mul => (sk.mul_tweak(by), pk.mul_tweak(by)),
    }
  }

  #[rstest]
  fn tweaks_agree_across_the_pair(
    #[values(Tweak::Add, Tweak::Mul)] op: Tweak,
    #[values(small_scalar(1), small_scalar(7), order_plus(-1))] by: [u8; BLS24_SK_LEN],
  ) {
    let sk = Bls24SecretKey::from_ikm(&SEEDS[0]).unwrap();
    let (tweaked_sk, tweaked_pk) = tweak(&sk, op, &by);
    assert_eq!(tweaked_sk.unwrap().public_key(), tweaked_pk.unwrap());
  }

  /// The tweaks add and multiply modulo the order.
  #[rstest]
  fn tweaks_follow_scalar_arithmetic() {
    let sk = Bls24SecretKey::from_ikm(&SEEDS[0]).unwrap();
    let wrapped = sk.add_tweak(&order_plus(-1)).unwrap();
    assert_eq!(wrapped.add_tweak(&small_scalar(1)).unwrap(), sk);
    assert_eq!(sk.mul_tweak(&small_scalar(1)).unwrap(), sk);
    assert_eq!(sk.mul_tweak(&order_plus(-1)).unwrap(), sk.negate().unwrap());
    assert_eq!(
      sk.add_tweak(&sk.to_bytes()).unwrap(),
      sk.mul_tweak(&small_scalar(2)).unwrap()
    );
  }

  /// Tweaks at or past the order, and a product with zero, are refused by
  /// both halves of the pair.
  #[rstest]
  #[case::add_order(Tweak::Add, order_plus(0))]
  #[case::add_max(Tweak::Add, [0xFF; BLS24_SK_LEN])]
  #[case::mul_order(Tweak::Mul, order_plus(0))]
  #[case::mul_zero(Tweak::Mul, [0; BLS24_SK_LEN])]
  fn tweaks_refused(#[case] op: Tweak, #[case] by: [u8; BLS24_SK_LEN]) {
    let sk = Bls24SecretKey::from_ikm(&SEEDS[0]).unwrap();
    let (tweaked_sk, tweaked_pk) = tweak(&sk, op, &by);
    assert_eq!(tweaked_sk.err(), Some(Bls24Error::InvalidTweak));
    assert_eq!(tweaked_pk.err(), Some(Bls24Error::InvalidTweak));
  }

  /// Adding the negated key leaves zero, which names no key.
  #[rstest]
  fn cancelling_tweak_refused() {
    let sk = Bls24SecretKey::from_ikm(&SEEDS[0]).unwrap();
    let (tweaked_sk, tweaked_pk) = tweak(&sk, Tweak::Add, &negate_scalar(&sk.to_bytes()));
    assert_eq!(tweaked_sk.err(), Some(Bls24Error::InvalidTweak));
    assert_eq!(tweaked_pk.err(), Some(Bls24Error::InvalidTweak));
  }

  /// A zeroized key refuses the tweak a live key takes.
  #[rstest]
  fn zeroized_key_refuses_tweaks(#[values(Tweak::Add, Tweak::Mul)] op: Tweak) {
    let mut sk = Bls24SecretKey::from_ikm(&SEEDS[0]).unwrap();
    assert!(tweak(&sk, op, &small_scalar(1)).0.is_ok());
    sk.zeroize();
    assert_eq!(
      tweak(&sk, op, &small_scalar(1)).0.err(),
      Some(Bls24Error::InvalidSecretKey)
    );
  }

  #[rstest]
  fn negation_agrees_across_the_pair() {
    let sk = Bls24SecretKey::from_ikm(&SEEDS[0]).unwrap();
    let negated = sk.negate().unwrap();
    assert_ne!(negated, sk);
    assert_eq!(negated.public_key(), sk.public_key().negate().unwrap());
    assert_eq!(negated.negate().unwrap(), sk);

    let mut zeroized = sk.clone();
    zeroized.zeroize();
    assert_eq!(zeroized.negate().err(), Some(Bls24Error::InvalidSecretKey));
  }
}
