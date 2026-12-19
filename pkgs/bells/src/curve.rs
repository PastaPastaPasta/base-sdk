//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Projective points of `y^2 = x^3 + b` and their group law.

use crate::error::Error;
use crate::field::{Element, SignedField};
use crate::macros::impl_coefficient_ops;
use crate::params::{naf, Repr, ScalarField};

use ff::PrimeField;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroize;

use core::fmt::Debug;

/// A curve `y^2 = x^3 + b` and the scalars that multiply its points.
pub trait CurveSpec: 'static + Copy + Debug + Default + Eq + core::hash::Hash + Send + Sync {
  /// The field of the coordinates.
  type Base: SignedField;

  /// The field of the scalars, of order `r`.
  type Scalar: ScalarField;

  /// The compressed encoding of a point.
  type Repr: Repr;

  /// The operations on the points.
  type Ops: PointOps<Self>;

  /// `b` of the curve.
  const B: Self::Base;

  /// The generator of the group of order `r`.
  const GENERATOR: Projective<Self>;

  /// Whether a point of the curve is in the group of order `r`. Its input is
  /// public.
  fn is_torsion_free(point: &Projective<Self>) -> bool;
}

/// The arithmetic and encoding of the points of `C`.
pub trait PointOps<C: CurveSpec> {
  /// Returns the sum of two points.
  fn add(lhs: &Projective<C>, rhs: &Projective<C>) -> Projective<C>;

  /// Returns twice the point.
  fn double(point: &Projective<C>) -> Projective<C>;

  /// Returns the point times a scalar that may be secret, in constant time.
  fn times(point: &Projective<C>, scalar: &C::Scalar) -> Projective<C>;

  /// Reads a compressed point of the group or the point at infinity.
  ///
  /// # Errors
  ///
  /// Returns the errors of `encoding::decode`.
  fn decode(bytes: &C::Repr) -> Result<Projective<C>, Error>;

  /// Writes the point, compressed.
  fn encode(point: &Projective<C>) -> C::Repr;
}

/// The point `(x / z, y / z)`, or the point at infinity when `z` is zero.
#[derive(Clone, Copy, Debug)]
pub struct Projective<C: CurveSpec> {
  pub(crate) x: C::Base,
  pub(crate) y: C::Base,
  pub(crate) z: C::Base,
}

/// Coordinates of a point other than the point at infinity.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Affine<F> {
  pub(crate) x: F,
  pub(crate) y: F,
}

impl<C: CurveSpec> Projective<C> {
  pub(crate) const IDENTITY: Self = Self {
    x: C::Base::ZERO,
    y: C::Base::ONE,
    z: C::Base::ZERO,
  };

  pub(crate) const fn from_affine(x: C::Base, y: C::Base) -> Self {
    Self { x, y, z: C::Base::ONE }
  }

  pub(crate) fn is_identity(&self) -> Choice {
    self.z.is_zero()
  }

  /// Returns the coordinates, none for the point at infinity.
  pub(crate) fn affine(&self) -> Option<Affine<C::Base>> {
    let z_inverse = Option::<C::Base>::from(self.z.invert())?;
    Some(Affine {
      x: self.x * z_inverse,
      y: self.y * z_inverse,
    })
  }

  /// Whether `y^2 z = x^3 + b z^3`. The point at infinity is on the curve.
  #[cfg(all(test, feature = "p509"))]
  pub(crate) fn is_on_curve(&self) -> Choice {
    let z_squared = self.z.square();
    let lhs = self.y.square() * self.z;
    let rhs = self.x.square() * self.x + C::B * z_squared * self.z;
    lhs.ct_eq(&rhs) | (self.x.is_zero() & self.z.is_zero())
  }

  pub(crate) fn neg(&self) -> Self {
    Self { y: -self.y, ..*self }
  }

  /// Returns `3 b a`.
  fn mul_by_3b(a: C::Base) -> C::Base {
    a * (C::B.double() + C::B)
  }

  /// Returns the sum, by algorithm 7 of Renes, Costello and Batina, complete
  /// for pairs whose difference has an order other than 2.
  pub(crate) fn add(&self, rhs: &Self) -> Self {
    let t0 = self.x * rhs.x;
    let t1 = self.y * rhs.y;
    let t2 = self.z * rhs.z;
    let t3 = (self.x + self.y) * (rhs.x + rhs.y) - (t0 + t1);
    let t4 = (self.y + self.z) * (rhs.y + rhs.z) - (t1 + t2);
    let x3 = (self.x + self.z) * (rhs.x + rhs.z);
    let y3 = x3 - (t0 + t2);
    let t0 = t0.double() + t0;
    let t2 = Self::mul_by_3b(t2);
    let z3 = t1 + t2;
    let t1 = t1 - t2;
    let y3 = Self::mul_by_3b(y3);
    let x3 = t3 * t1 - t4 * y3;
    let y3 = t1 * z3 + y3 * t0;
    let z3 = z3 * t4 + t0 * t3;
    Self { x: x3, y: y3, z: z3 }
  }

  /// Returns twice the point, by algorithm 9 of Renes, Costello and Batina.
  pub(crate) fn double(&self) -> Self {
    let t0 = self.y.square();
    let z3 = t0.double().double().double();
    let t1 = self.y * self.z;
    let t2 = Self::mul_by_3b(self.z.square());
    let x3 = t2 * z3;
    let y3 = t0 + t2;
    let z3 = t1 * z3;
    let t2 = t2.double() + t2;
    let t0 = t0 - t2;
    let y3 = x3 + t0 * y3;
    let x3 = (t0 * (self.x * self.y)).double();
    Self { x: x3, y: y3, z: z3 }
  }

  /// Returns the point times a scalar that may be secret, in constant time.
  pub(crate) fn mul_ct(&self, scalar: &C::Scalar) -> Self {
    let mut table = [Self::IDENTITY; 16];
    for i in 1..16 {
      table[i] = table[i - 1].add(self);
    }
    let mut repr = scalar.to_repr();
    let mut product = Self::IDENTITY;
    for byte in repr.as_ref() {
      for nibble in [byte >> 4, byte & 0x0f] {
        product = product.double().double().double().double();
        let mut entry = Self::IDENTITY;
        for (i, candidate) in table.iter().enumerate() {
          entry.conditional_assign(candidate, (i as u8).ct_eq(&nibble));
        }
        product = product.add(&entry);
      }
    }
    repr.as_mut().zeroize();
    product
  }

  /// Returns the sum of any two public points of the curve. `add` gives
  /// `(0, 0, 0)` exactly for a difference of order 2, and the chord through
  /// the two points gives the sum then.
  ///
  /// # References
  ///
  /// - Sections 2 and 3, "Preliminaries" and "Complete addition formulas", "Complete addition formulas for prime order elliptic curves", IACR ePrint 2015/1060 <https://eprint.iacr.org/2015/1060>
  ///
  ///   > Then either X3 , Y3 and Z3 are all zero at P and Q, or else
  ///   > (X3 : Y3 : Z3 ) is an element of E(K) and is equal to P + Q. If the
  ///   > first holds, we say that the pair (P, Q) is exceptional for the
  ///   > addition law.
  ///
  ///   > Bosma and Lenstra prove that a pair of points (P, Q) is exceptional
  ///   > for this addition law if and only if P - Q is a point of order two.
  ///
  /// - Section 2.2.1, "Elliptic Curves over Fp", SEC 1: Elliptic Curve Cryptography, version 2.0 <https://www.secg.org/sec1-v2.pdf>
  ///
  ///   > 3. Rule to add two points with the same x-coordinates when the points
  ///   > are either distinct or have y-coordinate 0
  ///
  ///   > 4. Rule to add two points with different x-coordinates
  pub(crate) fn add_vartime(&self, rhs: &Self) -> Self {
    let sum = self.add(rhs);
    if !bool::from(sum.z.is_zero() & sum.y.is_zero()) {
      return sum;
    }
    match (self.affine(), rhs.affine()) {
      (None, _) => *rhs,
      (_, None) => *self,
      // Points of one abscissa differ by a point of order 2 only as `P`
      // and `-P`.
      (Some(p), Some(q)) if p.x == q.x => Self::IDENTITY,
      (Some(p), Some(q)) => {
        let slope = (q.y - p.y) * (q.x - p.x).invert().unwrap_or(C::Base::ZERO);
        let x = slope.square() - p.x - q.x;
        Self::from_affine(x, slope * (p.x - x) - p.y)
      }
    }
  }

  /// Returns the point times a public number given as big-endian bytes.
  #[cfg(all(test, feature = "p509"))]
  pub(crate) fn mul_vartime_be(&self, scalar: &[u8]) -> Self {
    let mut product = Self::IDENTITY;
    for byte in scalar {
      for shift in (0..8).rev() {
        product = product.double();
        if (byte >> shift) & 1 == 1 {
          product = product.add_vartime(self);
        }
      }
    }
    product
  }

  /// Returns the point times a public `value`.
  pub(crate) fn mul_vartime(&self, value: i64) -> Self {
    let (plus, minus) = if value < 0 {
      (self.neg(), *self)
    } else {
      (*self, self.neg())
    };
    naf(value.unsigned_abs())
      .iter()
      .rev()
      .fold(Self::IDENTITY, |product, digit| {
        let product = product.double();
        match digit {
          1 => product.add_vartime(&plus),
          -1 => product.add_vartime(&minus),
          _ => product,
        }
      })
  }
}

impl_coefficient_ops!(@select [C: CurveSpec] Projective<C> { x, y, z });

impl<C: CurveSpec> ConstantTimeEq for Projective<C> {
  fn ct_eq(&self, other: &Self) -> Choice {
    let same = (self.x * other.z).ct_eq(&(other.x * self.z)) & (self.y * other.z).ct_eq(&(other.y * self.z));
    self.is_identity().ct_eq(&other.is_identity()) & same
  }
}

impl<C: CurveSpec> PartialEq for Projective<C> {
  fn eq(&self, other: &Self) -> bool {
    self.ct_eq(other).into()
  }
}

impl<C: CurveSpec> Eq for Projective<C> {}

impl<C: CurveSpec> Default for Projective<C> {
  fn default() -> Self {
    Self::IDENTITY
  }
}

impl<C: CurveSpec> core::hash::Hash for Projective<C> {
  fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
    self.affine().hash(state);
  }
}

#[cfg(all(test, feature = "p509"))]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::encoding::lift_x;
  use crate::group::{G1Curve, G2Curve};
  use crate::params::Bls24Params;
  use crate::prelude::*;
  use crate::tests::{increment, order_be, per_curve, sample_fp};

  use dash_dev::rng::SeededRng;
  use ff::Field;

  /// The complete formulas give a group law on points in and out of G1.
  fn assert_group_law<P: Bls24Params>() {
    let points: Vec<_> = sample_fp::<P>(12)
      .into_iter()
      .filter_map(|x| lift_x::<G1Curve<P>>(x, false).ok())
      .collect();
    let [p, q, r] = [points[0], points[1], points[2]];
    assert_eq!(p.add(&q).add(&r), p.add(&q.add(&r)));
    assert_eq!(p.add(&q), q.add(&p));
    assert_eq!(p.add(&p), p.double());
    assert!(bool::from(p.add(&p.neg()).is_identity()));
    assert_eq!(p.add(&Projective::IDENTITY), p);
    assert!(bool::from(Projective::<G1Curve<P>>::IDENTITY.double().is_identity()));
    assert_eq!(p.mul_vartime(5), p.double().double().add(&p));
    assert_eq!(p.mul_vartime(-3), p.add(&p).add(&p).neg());
    for k in [0u64, 1, 2, 15, 16, 17, 0x1234_5678_9abc_def1, P::SEED.unsigned_abs()] {
      assert_eq!(p.mul_ct(&P::Fr::from(k)), p.mul_vartime(k as i64), "{k}");
      assert_eq!(p.mul_vartime(-(k as i64)), p.mul_vartime(k as i64).neg(), "{k}");
    }
    let minus_one = -P::Fr::ONE;
    assert_eq!(p.mul_ct(&minus_one), p.mul_vartime_be(minus_one.to_repr().as_ref()));
    let affine = p.affine().unwrap();
    assert_eq!(Projective::<G1Curve<P>>::from_affine(affine.x, affine.y), p);
    assert!(Projective::<G1Curve<P>>::IDENTITY.affine().is_none());
  }

  per_curve!(group_law, assert_group_law);

  /// Constant-time multiples agree with double-and-add at the ends of the
  /// scalar field and at random scalars, and the group order annihilates.
  fn assert_scalar_multiples<P: Bls24Params>() {
    fn check<C: CurveSpec>(generator: Projective<C>, order: &[u8]) {
      let mut rng = SeededRng(5);
      let mut above = order.to_vec();
      increment(&mut above);
      let (a, b) = (C::Scalar::random(&mut rng), C::Scalar::random(&mut rng));
      for k in [C::Scalar::ZERO, C::Scalar::ONE, -C::Scalar::ONE, a] {
        assert_eq!(generator.mul_ct(&k), generator.mul_vartime_be(k.to_repr().as_ref()));
      }
      let point = generator.mul_ct(&a);
      assert_eq!(point.add(&generator.mul_ct(&b)), generator.mul_ct(&(a + b)));
      assert_eq!(point.mul_ct(&b), generator.mul_ct(&(a * b)));
      assert!(bool::from(point.mul_vartime_be(order).is_identity()));
      assert_eq!(point.mul_vartime_be(&above), point);
      assert!(bool::from(
        point.mul_ct(&C::Scalar::from_be_bytes_reduced(order)).is_identity()
      ));
      assert_eq!(point.mul_ct(&C::Scalar::from_be_bytes_reduced(&above)), point);
    }
    let order = order_be::<P>();
    check(G1Curve::<P>::GENERATOR, &order);
    check(G2Curve::<P>::GENERATOR, &order);
  }

  per_curve!(scalar_multiples, assert_scalar_multiples);
}
