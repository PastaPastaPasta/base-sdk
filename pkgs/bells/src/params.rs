//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Parameters of a BLS24 curve.

use crate::curve::PointOps;
use crate::field::SignedField;
use crate::group::{G1Curve, G2Curve, G1, G2};
use crate::prelude::*;

use digest::block_api::{BlockSizeUser, EagerHash};
use digest::Digest;
use ff::PrimeField;
use subtle::{Choice, CtOption};
use zeroize::Zeroize;

use core::fmt::Debug;

/// The sextic twist that carries G2, over `Fp4 = Fp2[v] / (v^2 - (1 + u))`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Twist {
  /// The divisive twist `y^2 = x^3 + b / v`.
  D,
  /// The multiplicative twist `y^2 = x^3 + b v`.
  M,
}

/// The constants of the Shallue-van de Woestijne map to a curve.
///
/// # References
///
/// - Appendix F.1, "Shallue-van de Woestijne Method", RFC 9380 <https://datatracker.ietf.org/doc/rfc9380>
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Svdw<F> {
  /// `Z`, the first that the search of appendix H.1 finds.
  pub(crate) z: F,
  /// `g(Z)`
  pub(crate) c1: F,
  /// `-Z / 2`
  pub(crate) c2: F,
  /// `sqrt(-g(Z) * 3 * Z^2)`, with `sgn0(c3) = 0`.
  pub(crate) c3: F,
  /// `-4 * g(Z) / (3 * Z^2)`
  pub(crate) c4: F,
}

/// The base field of a curve, with the constants that follow from the seed,
/// `b` and the twist of the curve.
pub trait BaseField: SignedField {
  /// Bits of the modulus, `ceil(log2(p))`.
  const BITS: usize;

  /// `b` of `y^2 = x^3 + b`.
  const B: Self;

  /// `b` of the twist, as the coefficients of `(c0 + c1 u) + (c2 + c3 u) v`.
  const TWIST_B: [Self; 4];

  /// The cube root of unity for which `(BETA * x, y)` is `-x0^4` times
  /// `(x, y)` on G1.
  const BETA: Self;

  /// `v^(p - 1)`, an element of `Fp2`.
  const FROBENIUS_V: [Self; 2];

  /// `w^(p - 1) / v`, an element of `Fp2`.
  const FROBENIUS_W: [Self; 2];

  /// The factors in `Fp2` that take the coefficient of `w^k` of an element
  /// of `Fp24` to that of its power to `p`, for `k` from 0 to 5.
  ///
  /// The coefficient `a0 + a1 v` goes to the conjugate of `a0` times the
  /// first factor and the conjugate of `a1` times the second. An even `k`
  /// has the products in that order, and an odd `k` in the reverse.
  const FROBENIUS: [[[Self; 2]; 2]; 6];

  /// The constants of the map to the curve.
  const SVDW: Svdw<Self>;

  /// Returns the number big-endian `bytes` are, modulo the modulus.
  fn from_be_bytes_reduced(bytes: &[u8]) -> Self;

  /// Returns the sum of the products of the `plus` pairs, less the products
  /// of the `minus` pairs.
  fn sum_of_products<const N: usize, const M: usize>(plus: &[(Self, Self); N], minus: &[(Self, Self); M]) -> Self;

  /// Returns a square root in constant time, none for a non-square.
  fn sqrt(&self) -> CtOption<Self>;

  /// `sgn0`, whether the number is odd.
  ///
  /// # References
  ///
  /// - Section 4.1, "The sgn0 Function", RFC 9380 <https://datatracker.ietf.org/doc/rfc9380>
  fn is_odd(&self) -> Choice;
}

/// The scalar field of a curve.
pub trait ScalarField: PrimeField<Repr: Zeroize> + Zeroize {
  /// Returns the number big-endian `bytes` are, modulo the group order.
  fn from_be_bytes_reduced(bytes: &[u8]) -> Self;
}

/// A fixed-size byte encoding usable as an `ff` or `group` representation.
pub trait Repr: Copy + Default + Send + Sync + 'static + AsRef<[u8]> + AsMut<[u8]> + Debug + Eq {}

impl<T: Copy + Default + Send + Sync + 'static + AsRef<[u8]> + AsMut<[u8]> + Debug + Eq> Repr for T {}

/// The definition of one BLS24 curve, by its seed, `b`, twist, generators and
/// ciphersuite.
///
/// The seed `x0` gives the group order `r = x0^8 - x0^4 + 1` and the prime
/// `p = (x0 - 1)^2 r / 3 + x0`, which is `3 mod 4`.
pub trait Bls24Params:
  'static + Copy + Debug + Default + Eq + core::hash::Hash + Send + Sync + crate::sealed::Sealed + CurveOps
{
  /// The base field.
  type Fp: BaseField;
  /// The scalar field, of the group order `r`.
  type Fr: ScalarField;
  /// The compressed encoding of a point of G1.
  type G1Repr: Repr;
  /// The compressed encoding of a point of G2.
  type G2Repr: Repr;

  /// The seed `x0`.
  const SEED: i64;
  /// A generator of the multiplicative group of the scalar field.
  const SCALAR_GENERATOR: u32;

  /// The twist that carries G2.
  const TWIST: Twist;

  /// `b` of `y^2 = x^3 + b`.
  const B: i64;

  /// The generator of G1, the cofactor times the point of the least integer
  /// abscissa.
  const G1_GENERATOR: [Self::Fp; 2];
  /// The generator of G2, the cofactor times the point of the least integer
  /// abscissa. Each coordinate is four coefficients.
  const G2_GENERATOR: [[Self::Fp; 4]; 2];

  /// The hash of `expand_message_xmd`.
  type ExpandHash: Digest + BlockSizeUser;
  /// The security level `k` of `hash_to_field`.
  const SECURITY_BITS: usize;
  /// The domain separation tag of signatures.
  const SIG_DST: &'static [u8];
  /// The domain separation tag of proofs of possession.
  const POP_DST: &'static [u8];

  /// `H` of KeyGen.
  type KeyHash: Digest + BlockSizeUser + Clone + EagerHash;

  /// Overwrites as much stack below the caller as a secret operation of the
  /// curve uses, at best effort.
  fn wipe_stack();
}

/// The operations of the curve `P`, those on the points of G1 and G2, hashing
/// to G1 and the pairing check.
pub trait CurveOps<P: Bls24Params = Self>: PointOps<G1Curve<P>> + PointOps<G2Curve<P>> {
  /// `hash_to_curve` into G1.
  fn hash_to_g1(message: &[u8], dst: &[u8]) -> G1<P>;

  /// Whether the product of the pairings of the pairs is one.
  fn pairing_product_is_one(pairs: &[(G1<P>, G2<P>)]) -> bool;
}

/// Returns the non-adjacent form of `value`, least significant digit first.
pub(crate) fn naf(mut value: u64) -> Vec<i8> {
  let mut digits = Vec::with_capacity(65);
  while value != 0 {
    let digit = if value & 1 == 1 { 2 - (value % 4) as i8 } else { 0 };
    digits.push(digit);
    // Halving first keeps the carry of a negative digit within `u64`.
    value = (value >> 1) + u64::from(digit == -1);
  }
  digits
}

#[cfg(all(test, feature = "p509"))]
mod tests {
  use super::*;

  use dash_dev::rng::SeededRng;
  use rand_core::Rng;
  use rstest::rstest;

  /// The digits weigh to the value with no two neighbours set, up to both
  /// ends of `u64`.
  #[rstest]
  fn naf_digits_weigh_to_the_value() {
    let mut rng = SeededRng(1);
    let edges = [0, 1, 3, u64::MAX - 1, u64::MAX];
    for value in edges.into_iter().chain((0..256).map(|_| rng.next_u64())) {
      let digits = naf(value);
      let weight = digits
        .iter()
        .rev()
        .fold(0i128, |sum, digit| 2 * sum + i128::from(*digit));
      assert_eq!(weight, i128::from(value));
      assert!(digits.windows(2).all(|pair| pair[0] == 0 || pair[1] == 0), "{value:#x}");
    }
  }
}
