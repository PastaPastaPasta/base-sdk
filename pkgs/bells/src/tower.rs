//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Extension fields of a BLS24 curve.

use crate::field::{Element, Quadratic, QuadraticConfig};
use crate::params::{BaseField, Bls24Params};

use core::fmt::Debug;
use core::marker::PhantomData;

/// `Fp2 = Fp[u] / (u^2 + 1)` over the base field of `P`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Fp2Config<P>(PhantomData<P>);

impl<P: Bls24Params> QuadraticConfig for Fp2Config<P> {
  type Base = P::Fp;

  fn mul_by_non_residue(a: P::Fp) -> P::Fp {
    -a
  }
}

/// The quadratic extension of the base field.
pub type Fp2<P> = Quadratic<Fp2Config<P>>;

/// `Fp4 = Fp2[v] / (v^2 - (1 + u))` over `Fp2` of `P`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Fp4Config<P>(PhantomData<P>);

impl<P: Bls24Params> QuadraticConfig for Fp4Config<P> {
  type Base = Fp2<P>;

  /// Returns `a * (1 + u)`.
  fn mul_by_non_residue(a: Fp2<P>) -> Fp2<P> {
    Fp2::new(a.c0 - a.c1, a.c0 + a.c1)
  }
}

/// The quartic extension of the base field, the field of the twist.
pub type Fp4<P> = Quadratic<Fp4Config<P>>;

impl<P: Bls24Params> Fp4<P> {
  /// Returns `(c0 + c1 * u) + (c2 + c3 * u) * v`.
  pub(crate) const fn from_coefficients(c: [P::Fp; 4]) -> Self {
    Self::new(Fp2::new(c[0], c[1]), Fp2::new(c[2], c[3]))
  }

  /// Returns the power to `p`.
  pub(crate) fn frobenius(&self) -> Self {
    let [v0, v1] = P::Fp::FROBENIUS_V;
    Self::new(self.c0.conjugate(), self.c1.conjugate() * Fp2::new(v0, v1))
  }
}

/// Returns `w^(k * (p - 1))` for `k` from 0 to 5.
pub(crate) fn frobenius_w_powers<P: Bls24Params>() -> [Fp4<P>; 6] {
  let [w0, w1] = P::Fp::FROBENIUS_W;
  let w = Fp4::new(Fp2::ZERO, Fp2::new(w0, w1));
  let mut powers = [Fp4::ONE; 6];
  for k in 1..6 {
    powers[k] = powers[k - 1] * w;
  }
  powers
}

#[cfg(all(test, feature = "p509"))]
mod tests {
  use super::*;
  use crate::prelude::*;
  use crate::tests::{be_words, modulus_be, per_curve, sample_fp, sample_fp4};

  fn check_field<F: Element>(elements: &[F]) {
    let [a, b, c] = [elements[0], elements[1], elements[2]];
    assert_eq!((a * b) * c, a * (b * c));
    assert_eq!(a * b, b * a);
    assert_eq!(a * (b + c), a * b + a * c);
    assert_eq!(a * (b - c), a * b - a * c);
    assert_eq!(a.square(), a * a);
    assert_eq!(a.double(), a + a);
    assert_eq!(a * F::ONE, a);
    assert_eq!(a + -a, F::ZERO);
    assert_eq!(a * a.invert().unwrap(), F::ONE);
    assert!(bool::from(F::ZERO.invert().is_none()));
    assert!(bool::from(F::ZERO.is_zero()) && !bool::from(a.is_zero()));
    assert_ne!(F::ONE, F::ZERO);
    assert!(bool::from(a.ct_eq(&a)) && !bool::from(a.ct_eq(&(a + F::ONE))));
    assert_eq!(a.pow_vartime(&[5]), a.square().square() * a);
    assert_eq!(a.pow_vartime(&[0, 1]), (0..64).fold(a, |x, _| x.square()));
  }

  /// The extensions are fields that adjoin the roots the tower names.
  fn assert_tower_is_a_field<P: Bls24Params>() {
    let fp4 = sample_fp4::<P>(18);
    let fp2: Vec<Fp2<P>> = fp4.iter().map(|a| a.c0).collect();
    check_field(&sample_fp::<P>(3));
    check_field(&fp2);
    check_field(&fp4);

    let u = Fp2::<P>::new(P::Fp::ZERO, P::Fp::ONE);
    assert_eq!(u.square(), -Fp2::ONE);
    let v = Fp4::<P>::new(Fp2::ZERO, Fp2::ONE);
    assert_eq!(v.square(), Fp4::new(Fp2::ONE + u, Fp2::ZERO));
    assert_eq!(Fp4Config::<P>::mul_by_non_residue(u), (Fp2::ONE + u) * u);
  }

  per_curve!(tower_is_a_field, assert_tower_is_a_field);

  /// The Frobenius constants give the power to `p`.
  fn assert_frobenius_is_the_power_to_the_prime<P: Bls24Params>() {
    let p = be_words(&modulus_be::<P>());
    for a in sample_fp4::<P>(2) {
      assert_eq!(a.frobenius(), a.pow_vartime(&p));
    }
  }

  per_curve!(
    frobenius_is_the_power_to_the_prime,
    assert_frobenius_is_the_power_to_the_prime
  );
}
