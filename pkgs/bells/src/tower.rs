//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Extension fields of a BLS24 curve.

use crate::field::{batch_invert, Element, Quadratic, QuadraticConfig};
use crate::macros::impl_coefficient_ops;
use crate::params::{BaseField, Bls24Params};
use crate::prelude::*;

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};

use core::fmt::Debug;
use core::marker::PhantomData;
use core::ops::Mul;

/// `Fp2 = Fp[u] / (u^2 + 1)` over the base field of `P`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Fp2Config<P>(PhantomData<P>);

impl<P: Bls24Params> QuadraticConfig for Fp2Config<P> {
  type Base = P::Fp;

  fn mul_by_non_residue(a: P::Fp) -> P::Fp {
    -a
  }

  fn mul(a: Fp2<P>, b: Fp2<P>) -> Fp2<P> {
    Fp2::new(
      P::Fp::sum_of_products(&[(a.c0, b.c0)], &[(a.c1, b.c1)]),
      P::Fp::sum_of_products(&[(a.c0, b.c1), (a.c1, b.c0)], &[]),
    )
  }

  /// Returns `(c0 + c1) * (c0 - c1)` and `2 * c0 * c1`.
  fn square(a: Fp2<P>) -> Fp2<P> {
    Fp2::new((a.c0 + a.c1) * (a.c0 - a.c1), (a.c0 * a.c1).double())
  }
}

/// The quadratic extension of the base field.
pub type Fp2<P> = Quadratic<Fp2Config<P>>;

impl<P: Bls24Params> Fp2<P> {
  /// Returns the sum of the products of the `N` pairs, for `M = 2 * N`. Each
  /// coefficient is one sum of products of the base field.
  fn sum_of_products<const N: usize, const M: usize>(pairs: &[(Self, Self); N]) -> Self {
    const { assert!(M == 2 * N, "a product in Fp2 is two of the base field") };
    let mut plus = [(P::Fp::ZERO, P::Fp::ZERO); N];
    let mut minus = plus;
    let mut imaginary = [(P::Fp::ZERO, P::Fp::ZERO); M];
    for (i, (a, b)) in pairs.iter().enumerate() {
      (plus[i], minus[i]) = ((a.c0, b.c0), (a.c1, b.c1));
      (imaginary[2 * i], imaginary[2 * i + 1]) = ((a.c0, b.c1), (a.c1, b.c0));
    }
    Self::new(
      P::Fp::sum_of_products(&plus, &minus),
      P::Fp::sum_of_products(&imaginary, &[]),
    )
  }
}

/// `Fp4 = Fp2[v] / (v^2 - (1 + u))` over `Fp2` of `P`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Fp4Config<P>(PhantomData<P>);

impl<P: Bls24Params> QuadraticConfig for Fp4Config<P> {
  type Base = Fp2<P>;

  /// Returns `a * (1 + u)`.
  fn mul_by_non_residue(a: Fp2<P>) -> Fp2<P> {
    Fp2::new(a.c0 - a.c1, a.c0 + a.c1)
  }

  fn mul(a: Fp4<P>, b: Fp4<P>) -> Fp4<P> {
    Fp4::new(
      Fp2::sum_of_products::<2, 4>(&[(a.c0, b.c0), (Self::mul_by_non_residue(a.c1), b.c1)]),
      Fp2::sum_of_products::<2, 4>(&[(a.c0, b.c1), (a.c1, b.c0)]),
    )
  }

  fn sum_of_two_products(a: Fp4<P>, b: Fp4<P>, c: Fp4<P>, d: Fp4<P>) -> Fp4<P> {
    Fp4::new(
      Fp2::sum_of_products::<4, 8>(&[
        (a.c0, b.c0),
        (Self::mul_by_non_residue(a.c1), b.c1),
        (c.c0, d.c0),
        (Self::mul_by_non_residue(c.c1), d.c1),
      ]),
      Fp2::sum_of_products::<4, 8>(&[(a.c0, b.c1), (a.c1, b.c0), (c.c0, d.c1), (c.c1, d.c0)]),
    )
  }

  fn square(a: Fp4<P>) -> Fp4<P> {
    Fp4::new(
      Fp2::sum_of_products::<2, 4>(&[(a.c0, a.c0), (Self::mul_by_non_residue(a.c1), a.c1)]),
      (a.c0 * a.c1).double(),
    )
  }
}

/// The quartic extension of the base field, the field of the twist.
pub type Fp4<P> = Quadratic<Fp4Config<P>>;

impl<P: Bls24Params> Fp4<P> {
  /// Returns `(c0 + c1 * u) + (c2 + c3 * u) * v`.
  pub(crate) const fn from_coefficients(c: [P::Fp; 4]) -> Self {
    Self::new(Fp2::new(c[0], c[1]), Fp2::new(c[2], c[3]))
  }

  /// Returns the product with an element of the base field.
  pub(crate) fn mul_by_fp(&self, factor: P::Fp) -> Self {
    Self::new(self.c0.mul_by_base(factor), self.c1.mul_by_base(factor))
  }

  /// Returns the product with `v`.
  pub(crate) fn mul_by_v(&self) -> Self {
    Self::new(Fp4Config::<P>::mul_by_non_residue(self.c1), self.c0)
  }

  /// Returns the power to `p` times `w^(k (p - 1))`, which takes the
  /// coefficient of `w^k` of an element of `Fp24` to that of its power to
  /// `p`. A `k` of zero gives the power to `p`.
  pub(crate) fn frobenius_at(&self, k: usize) -> Self {
    let [[f0, f1], [s0, s1]] = P::Fp::FROBENIUS[k];
    let first = self.c0.conjugate() * Fp2::new(f0, f1);
    let second = self.c1.conjugate() * Fp2::new(s0, s1);
    if k.is_multiple_of(2) {
      Self::new(first, second)
    } else {
      Self::new(second, first)
    }
  }
}

/// Returns `(low + high * y)^2` in `Fp4[y] / (y^2 - v)`.
fn fp8_square<P: Bls24Params>(low: Fp4<P>, high: Fp4<P>) -> (Fp4<P>, Fp4<P>) {
  let product = low * high;
  let c0 = (low + high) * (low + high.mul_by_v()) - product - product.mul_by_v();
  (c0, product.double())
}

/// Returns `3 * a + 2 * b`, by three sums.
fn triple_plus_double<F: Element>(a: F, b: F) -> F {
  (a + b).double() + a
}

/// Returns `3 * a - 2 * b`, by three sums.
fn triple_less_double<F: Element>(a: F, b: F) -> F {
  (a - b).double() + a
}

/// The element `c0 + c1 * s + c2 * s^2` of `Fp12 = Fp4[s] / (s^3 - v)`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Fp12<P: Bls24Params> {
  pub(crate) c0: Fp4<P>,
  pub(crate) c1: Fp4<P>,
  pub(crate) c2: Fp4<P>,
}

impl<P: Bls24Params> Fp12<P> {
  pub(crate) const fn new(c0: Fp4<P>, c1: Fp4<P>, c2: Fp4<P>) -> Self {
    Self { c0, c1, c2 }
  }

  /// Returns the product with `s`.
  pub(crate) fn mul_by_s(&self) -> Self {
    Self::new(self.c2.mul_by_v(), self.c0, self.c1)
  }

  /// Returns the product with `b0 + b1 * s`.
  pub(crate) fn mul_by_01(&self, b0: Fp4<P>, b1: Fp4<P>) -> Self {
    let v0 = self.c0 * b0;
    let v1 = self.c1 * b1;
    let c0 = v0 + ((self.c1 + self.c2) * b1 - v1).mul_by_v();
    let c1 = (self.c0 + self.c1) * (b0 + b1) - v0 - v1;
    let c2 = (self.c0 + self.c2) * b0 - v0 + v1;
    Self::new(c0, c1, c2)
  }
}

impl_coefficient_ops!([P: Bls24Params] Fp12<P> { c0, c1, c2 });

impl<P: Bls24Params> Mul for Fp12<P> {
  type Output = Self;

  fn mul(self, rhs: Self) -> Self {
    let v0 = self.c0 * rhs.c0;
    let v1 = self.c1 * rhs.c1;
    let v2 = self.c2 * rhs.c2;
    let c0 = v0 + ((self.c1 + self.c2) * (rhs.c1 + rhs.c2) - v1 - v2).mul_by_v();
    let c1 = (self.c0 + self.c1) * (rhs.c0 + rhs.c1) - v0 - v1 + v2.mul_by_v();
    let c2 = (self.c0 + self.c2) * (rhs.c0 + rhs.c2) - v0 - v2 + v1;
    Self::new(c0, c1, c2)
  }
}

impl<P: Bls24Params> Element for Fp12<P> {
  const ZERO: Self = Self::new(Fp4::ZERO, Fp4::ZERO, Fp4::ZERO);
  const ONE: Self = Self::new(Fp4::ONE, Fp4::ZERO, Fp4::ZERO);

  fn invert(&self) -> CtOption<Self> {
    let t0 = self.c0.square() - (self.c1 * self.c2).mul_by_v();
    let t1 = self.c2.square().mul_by_v() - self.c0 * self.c1;
    let t2 = self.c1.square() - self.c0 * self.c2;
    let norm = self.c0 * t0 + (self.c2 * t1 + self.c1 * t2).mul_by_v();
    norm
      .invert()
      .map(|inverse| Self::new(t0 * inverse, t1 * inverse, t2 * inverse))
  }
}

/// `Fp24 = Fp12[w] / (w^2 - s)` over `Fp12` of `P`, so `w^6 = v`. `c0` holds
/// the `Fp4` coefficients of even powers of `w`, `c1` those of odd powers.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Fp24Config<P>(PhantomData<P>);

impl<P: Bls24Params> QuadraticConfig for Fp24Config<P> {
  type Base = Fp12<P>;

  fn mul_by_non_residue(a: Fp12<P>) -> Fp12<P> {
    a.mul_by_s()
  }
}

/// The extension of degree 24, the field of the pairing.
pub type Fp24<P> = Quadratic<Fp24Config<P>>;

impl<P: Bls24Params> Fp24<P> {
  /// Returns the element whose coefficients of `w^0` to `w^5` are given.
  pub(crate) const fn from_coefficients(a: [Fp4<P>; 6]) -> Self {
    Self::new(Fp12::new(a[0], a[2], a[4]), Fp12::new(a[1], a[3], a[5]))
  }

  /// Returns the coefficients of `w^0` to `w^5`.
  pub fn coefficients(&self) -> [Fp4<P>; 6] {
    [self.c0.c0, self.c1.c0, self.c0.c1, self.c1.c1, self.c0.c2, self.c1.c2]
  }

  /// Returns the power to `p`.
  pub(crate) fn frobenius(&self) -> Self {
    let mut coefficients = self.coefficients();
    for (k, coefficient) in coefficients.iter_mut().enumerate() {
      *coefficient = coefficient.frobenius_at(k);
    }
    Self::from_coefficients(coefficients)
  }

  /// Returns the power to `p^k`.
  pub(crate) fn frobenius_k(&self, k: u32) -> Self {
    (0..k).fold(*self, |f, _| f.frobenius())
  }

  /// Returns the square of an element of the cyclotomic subgroup, by Granger
  /// and Scott.
  ///
  /// # References
  ///
  /// - Section 3.2, "Faster Squaring in the Cyclotomic Subgroup of Sixth Degree
  ///   Extensions", IACR ePrint 2009/565 <https://eprint.iacr.org/2009/565>
  pub fn cyclotomic_square(&self) -> Self {
    let a = self.coefficients();
    let (t0, t1) = fp8_square(a[0], a[3]);
    let [a1, a2, a4, a5] = Self::compressed_square(self.compress());
    Self::from_coefficients([
      triple_less_double(t0, a[0]),
      a1,
      a2,
      triple_plus_double(t1, a[3]),
      a4,
      a5,
    ])
  }

  /// Returns the coefficients of `w`, `w^2`, `w^4` and `w^5`, which determine
  /// an element of the cyclotomic subgroup.
  pub(crate) fn compress(&self) -> [Fp4<P>; 4] {
    [self.c1.c0, self.c0.c1, self.c0.c2, self.c1.c2]
  }

  /// Returns the compressed square of a compressed element of the cyclotomic
  /// subgroup. The four coefficients of the square depend on those of the
  /// element alone, which spares a third of the square.
  ///
  /// # References
  ///
  /// - Theorem 3.2, "Squaring in Cyclotomic Subgroups", IACR ePrint 2010/542 <https://eprint.iacr.org/2010/542>
  pub(crate) fn compressed_square([a1, a2, a4, a5]: [Fp4<P>; 4]) -> [Fp4<P>; 4] {
    let (t2, t3) = fp8_square(a1, a4);
    let (t4, t5) = fp8_square(a2, a5);
    [
      triple_plus_double(t5.mul_by_v(), a1),
      triple_less_double(t2, a2),
      triple_less_double(t4, a4),
      triple_plus_double(t3, a5),
    ]
  }

  /// Returns the elements of the cyclotomic subgroup that `compressed` holds,
  /// with one inversion for all.
  ///
  /// An element is `A + B w + C w^2` over `Fp4[y] / (y^2 - v)`, for `y = w^3`.
  /// The square of Granger and Scott takes `2 A B + y C^2` to
  /// `3 y C^2 + 2 conj(B)`, so `A` is `(y C^2 + conj(B)) / B`.
  ///
  /// # References
  ///
  /// - Section 3.2, "Faster Squaring in the Cyclotomic Subgroup of Sixth Degree
  ///   Extensions", IACR ePrint 2009/565 <https://eprint.iacr.org/2009/565>
  pub(crate) fn decompress(compressed: &[[Fp4<P>; 4]]) -> Vec<Self> {
    let mut inverses: Vec<Fp4<P>> = compressed
      .iter()
      .map(|[a1, _, a4, _]| a1.square() - a4.square().mul_by_v())
      .collect();
    batch_invert(&mut inverses);
    compressed
      .iter()
      .zip(inverses)
      .map(|(&[a1, a2, a4, a5], inverse)| {
        let (t0, t1) = fp8_square(a2, a5);
        let (r0, r1) = (t1.mul_by_v() + a1, t0 - a4);
        let a0 = (r0 * a1 - (r1 * a4).mul_by_v()) * inverse;
        let a3 = (r1 * a1 - r0 * a4) * inverse;
        // `B` is zero for the element one alone.
        let a0 = Fp4::conditional_select(&a0, &Fp4::ONE, inverse.is_zero());
        Self::from_coefficients([a0, a1, a2, a3, a4, a5])
      })
      .collect()
  }

  /// Returns the product with `c0 + c1 * w + c2 * w^2 + c3 * w^3`.
  pub(crate) fn mul_by_line(&self, [c0, c1, c2, c3]: [Fp4<P>; 4]) -> Self {
    let low = self.c0.mul_by_01(c0, c2);
    let high = self.c1.mul_by_01(c1, c3);
    let cross = (self.c0 + self.c1).mul_by_01(c0 + c1, c2 + c3) - low - high;
    Self::new(low + high.mul_by_s(), cross)
  }
}

#[cfg(all(test, feature = "p509"))]
mod tests {
  use super::*;
  use crate::tests::{be_words, modulus_be, per_curve, sample_fp, sample_fp24, sample_fp4};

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
    let fp12: Vec<Fp12<P>> = fp4.chunks(3).map(|c| Fp12::new(c[0], c[1], c[2])).collect();
    let fp24: Vec<Fp24<P>> = fp12.chunks(2).map(|c| Fp24::new(c[0], c[1])).collect();
    check_field(&sample_fp::<P>(3));
    check_field(&fp2);
    check_field(&fp4);
    check_field(&fp12);
    check_field(&fp24);

    let u = Fp2::<P>::new(P::Fp::ZERO, P::Fp::ONE);
    assert_eq!(u.square(), -Fp2::ONE);
    let v = Fp4::<P>::new(Fp2::ZERO, Fp2::ONE);
    assert_eq!(v.square(), Fp4::new(Fp2::ONE + u, Fp2::ZERO));
    assert_eq!(Fp4Config::<P>::mul_by_non_residue(u), (Fp2::ONE + u) * u);
    let s = Fp12::<P>::new(Fp4::ZERO, Fp4::ONE, Fp4::ZERO);
    assert_eq!(s * s * s, Fp12::new(v, Fp4::ZERO, Fp4::ZERO));
    let mut coefficients = [Fp4::ZERO; 6];
    coefficients[1] = Fp4::ONE;
    let w = Fp24::<P>::from_coefficients(coefficients);
    assert_eq!(w.square(), Fp24::new(s, Fp12::ZERO));
    for a in &fp24[..2] {
      assert_eq!(Fp24::from_coefficients(a.coefficients()), *a);
      assert_eq!(a.conjugate(), a.frobenius_k(12));
    }
  }

  per_curve!(tower_is_a_field, assert_tower_is_a_field);

  /// The Frobenius constants give the power to `p`.
  fn assert_frobenius_is_the_power_to_the_prime<P: Bls24Params>() {
    let p = be_words(&modulus_be::<P>());
    for a in sample_fp4::<P>(2) {
      assert_eq!(a.frobenius_at(0), a.pow_vartime(&p));
    }
    for a in sample_fp24::<P>(1) {
      assert_eq!(a.frobenius(), a.pow_vartime(&p));
      assert_eq!(a.frobenius_k(2), a.pow_vartime(&p).pow_vartime(&p));
    }
  }

  per_curve!(
    frobenius_is_the_power_to_the_prime,
    assert_frobenius_is_the_power_to_the_prime
  );

  /// The sparse products, the cyclotomic square and the Frobenius map agree
  /// with products of whole elements.
  fn assert_shortcuts_agree_with_products<P: Bls24Params>() {
    let zero = Fp4::<P>::ZERO;
    let fp4 = sample_fp4::<P>(3);
    let [a, b, c] = [fp4[0], fp4[1], fp4[2]];
    let fp24 = sample_fp24::<P>(4);
    for pair in fp24.chunks(2) {
      let (f, g) = (pair[0], pair[1]);
      let line = Fp24::from_coefficients([a, b, c, g.c0.c0, zero, zero]);
      assert_eq!(f.mul_by_line([a, b, c, g.c0.c0]), f * line);
      assert_eq!(Fp4::sum_of_two_products(a, b, c, g.c0.c0), a * b + c * g.c0.c0);
      assert_eq!(f.c0.mul_by_01(a, b), f.c0 * Fp12::new(a, b, zero));
      assert_eq!(f.c0.mul_by_s(), f.c0 * Fp12::new(zero, Fp4::ONE, zero));
      assert_eq!(a.mul_by_v(), a * Fp4::new(Fp2::ZERO, Fp2::ONE));
      let pairs = [
        (a.c0.c0, a.c0.c1),
        (a.c1.c0, a.c1.c1),
        (b.c0.c0, b.c0.c1),
        (b.c1.c0, b.c1.c1),
      ];
      let [first, second, third, fourth] = pairs.map(|(x, y)| x * y);
      assert_eq!(P::Fp::sum_of_products(&pairs, &[]), first + second + third + fourth);
      assert_eq!(
        P::Fp::sum_of_products(&[pairs[0], pairs[1]], &[pairs[2], pairs[3]]),
        first + second - third - fourth
      );
      let k = b.c0.c0;
      assert_eq!(a.mul_by_fp(k), a * Fp4::new(Fp2::new(k, P::Fp::ZERO), Fp2::ZERO));

      assert_eq!((f * g).frobenius(), f.frobenius() * g.frobenius());
      assert_eq!(f.frobenius_k(24), f);
      let unitary = f.conjugate() * f.invert().unwrap();
      let cyclotomic = unitary.frobenius_k(4) * unitary;
      assert_eq!(cyclotomic * cyclotomic.conjugate(), Fp24::ONE);
      assert_eq!(cyclotomic.cyclotomic_square(), cyclotomic.square());
      let squared = Fp24::compressed_square(cyclotomic.compress());
      assert_eq!(squared, cyclotomic.square().compress());
      assert_eq!(
        Fp24::decompress(&[cyclotomic.compress(), Fp24::<P>::ONE.compress(), squared]),
        [cyclotomic, Fp24::ONE, cyclotomic.square()]
      );
    }
  }

  per_curve!(shortcuts_agree_with_products, assert_shortcuts_agree_with_products);
}
