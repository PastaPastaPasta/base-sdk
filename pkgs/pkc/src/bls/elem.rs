//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Core's group elements as its arithmetic computes with them: dashbls's
//! `G1Element` and `G2Element`, apart from the wrapper's validity.
//!
//! A value is either a Group value, which blst computes, carried with the
//! coord tag Core's relic would give it, or an engine value with relic's
//! own coordinates (design §3.1, D27, Lemma T'). An operation stays on blst
//! while every operand is a Group value; otherwise each Group operand is
//! rebuilt into the engine, and the result keeps the engine's coordinates
//! even when it lands in the subgroup.

use super::blst_ffi;
use super::group::{G1Affine, G2Affine, Point, G1, G2};
use super::native::{G1Operand, Operand};
use super::relic::ep::Ep;
use super::relic::ep2::Ep2;
use super::relic::{Bn, Coord};
use super::scalar::{Fp, Fp2, Fr, FR_BITS};
use super::scheme_ctx::BlsSchemeKind;
use super::wrap_codec::{BlsPoint, BlsRepr, BlsWire, BlsWirePoint, COORD_MASK, FLAG_HIGH, FLAG_SIGN};
use super::wrap_value::BlsValue;
use super::{BLS_PK_LEN, BLS_SIG_LEN};
use crate::prelude::*;

#[cfg(feature = "codec")]
use dash_types::type_id::Unencodable;
use zeroize::Zeroize;

use core::fmt::{self, Debug, Formatter};

/// How [`BlsElem`] holds an element.
#[doc(hidden)]
#[derive(Clone, Debug)]
#[cfg_attr(feature = "codec", derive(Unencodable))]
pub enum BlsArith<P, E> {
  /// A point in the prime-order subgroup, computed by blst, with the coord
  /// tag Core's relic gives it; a `PROJC` identity is the infinity
  /// P + (-P) leaves.
  Group { point: P, tag: Coord },
  /// relic's coordinates.
  Relic(E),
}

/// relic's shape of an element, which the model target compares across the
/// two representations (BS11a-3 D18): the coord tag and which of x, y and
/// z are zero.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "codec", derive(Unencodable))]
pub struct BlsShape {
  /// Whether the tag is `PROJC`.
  pub projc: bool,
  /// Whether x, y and z are zero.
  pub zero: [bool; 3],
}

/// A G1 or G2 element as Core's dashbls holds it, the `impl` of a wrapper.
///
/// Its operations are dashbls's operators: [`Self::add`] is `operator+`,
/// [`Self::neg`] is `Negate`, [`Self::mul`] is `operator*` by a scalar,
/// [`Self::core_eq`] is `operator==` and [`Self::is_valid`] is `IsValid`.
/// They give Core's result on every element, including those off the
/// curve or outside the subgroup that legacy decoding admits.
#[cfg_attr(feature = "codec", derive(Unencodable))]
pub struct BlsElem<K: BlsWirePoint<N>, const N: usize>(K::Arith);

impl BlsElem<G1, BLS_PK_LEN> {
  /// `*this * k` for a secret key's stored bytes, at most `r`: blst's
  /// constant-time multiplication on a Group element, where it gives
  /// [`Self::mul`]'s element, and the engine (variable-time, as relic is in
  /// Core) on an engine one.
  pub(crate) fn mul_secret(&self, k: &[u8; 32]) -> Self {
    match &self.0 {
      BlsArith::Group { point, .. } => {
        let mut scalar = blst_ffi::scalar_from_bendian(k);
        let product = point.mul_scalar(&scalar.b, FR_BITS);
        scalar.b.zeroize();
        Self::group(product, Coord::Basic)
      }
      BlsArith::Relic(e) => {
        let mut k = Bn::from_bendian(k);
        let product = e.mul(&k);
        k.wipe();
        Self(BlsArith::Relic(product))
      }
    }
  }

  /// The basic serialization of a [`Self::mul_secret`] product: blst's
  /// constant-time compression on a Group element, which writes the same
  /// bytes, and the engine's on an engine one.
  pub(crate) fn secret_basic(&self) -> [u8; BLS_PK_LEN] {
    match &self.0 {
      BlsArith::Group { point, .. } => point.to_affine().compress(),
      BlsArith::Relic(_) => self.to_bytes(BlsSchemeKind::Basic),
    }
  }

  /// The wrapper `DHKeyExchange` leaves (`bls.cpp:215-227`) for a secret
  /// key's stored bytes `k`, at most `r` as [`Self::mul_secret`] needs:
  /// that product with [`Self::secret_basic`]'s bytes, so that on a Group
  /// element only blst's constant-time code sees the secret multiple.
  /// [`Self::mul`] and the `From` conversion are for public scalars
  /// (BS11a-3 D34).
  pub(crate) fn mul_secret_value(&self, k: &[u8; 32]) -> BlsValue<G1, BLS_PK_LEN> {
    let product = self.mul_secret(k);
    let basic = product.secret_basic();
    product.into_value(basic)
  }

  /// The key `VerifySecure` pairs: Core serializes each key under the flag
  /// and reads the bytes back with `G1Element::FromBytes(bytes, flag)`
  /// (`schemes.cpp:237-252`, `elements.cpp:24-87`). Under the legacy flag
  /// that reading checks nothing and resets relic's error code, so it throws
  /// on no bytes the serialization wrote (BL-399); under the basic flag it
  /// throws, here `None`, unless the point is valid.
  ///
  /// It reads x and y's sign with the `BASIC` tag. A point on the curve
  /// comes back as itself; an engine point off it is read again from its
  /// bytes, and relic's square root may put that on the curve. All-zero
  /// legacy bytes, which no wrapper decodes, read as the order-3 point
  /// (0, 2).
  pub(crate) fn redecode(value: &BlsValue<G1, BLS_PK_LEN>, flag: BlsSchemeKind) -> Option<Self> {
    let (basic, point, _) = value.parts();
    let read;
    let (basic, point) = match point {
      BlsPoint::Exotic => {
        match G1::decode_canonical(&G1::encode(basic, BlsSchemeKind::Legacy), BlsSchemeKind::Legacy) {
          Some(decoded) => {
            read = decoded;
            (&read.0, &read.1)
          }
          // The Exotic rebuild reads the bytes as relic does, so any x = 0
          // with a clear sign comes back as (0, 2).
          None => (basic, point),
        }
      }
      _ => (basic, point),
    };
    let key = Self::from_point(basic, point, Coord::Basic);
    match flag {
      BlsSchemeKind::Legacy => Some(key),
      BlsSchemeKind::Basic => key.is_valid().then_some(key),
    }
  }

  /// The generator, `G1Element::Generator`.
  pub(crate) fn generator() -> Self {
    Self::group(G1::generator(), Coord::Basic)
  }

  /// Each key times its weight, summed, or `None` with an engine element
  /// among them. The tag is always `BASIC`, whatever Core's would be.
  pub(crate) fn weighted_group_sum(keys: &[Self], weights: &[Fr]) -> Option<Self> {
    Self::group_points(keys).map(|points| Self::group(G1::sum_of_products(&points, weights), Coord::Basic))
  }

  /// The sum `VerifySecure` pairs: each key times its weight, added from the
  /// default element (`schemes.cpp:252-254`). A pairing does not read the
  /// tag, so group elements take one multi-scalar multiplication. The pairs
  /// end with the shorter list.
  pub(crate) fn weighted_operand(keys: &[Self], weights: &[Fr]) -> G1Operand {
    Self::weighted_group_sum(keys, weights)
      .unwrap_or_else(|| Self::weighted_fold(keys, weights))
      .into_operand()
  }

  /// The polynomial with these coefficients at `x`, by Horner's rule as
  /// `Poly::Evaluate` runs it: `y = y * x + c[i]` from the last coefficient
  /// down. While every coefficient but the constant is a group element, the
  /// `y * x` the constant is added to is one, whatever way it is computed.
  pub(crate) fn evaluate(coefficients: &[Self], x: &Fr) -> Self {
    let Some((constant, rest)) = coefficients.split_first() else {
      return Self::default();
    };
    let Some(points) = Self::group_points(rest) else {
      let x = x.to_bendian();
      return coefficients.iter().rev().fold(Self::default(), |y, c| y.mul(&x).add(c));
    };
    let powers: Vec<Fr> = core::iter::successors(Some(*x), |power| Some(*power * x))
      .take(points.len())
      .collect();
    Self::group(G1::sum_of_products(&points, &powers), Coord::Basic).add(constant)
  }
}

impl BlsElem<G2, BLS_SIG_LEN> {
  /// Each signature times its weight, added to the default element in order,
  /// the fold of `Poly::LagrangeInterpolate` and `AggregateSecure`. The pairs
  /// end with the shorter list.
  ///
  /// Group elements but the last finite term are summed at once. Adding that
  /// one, then an infinite term if any follow, leaves the tag the additions
  /// in order leave.
  pub(crate) fn weighted_sum(sigs: &[Self], weights: &[Fr]) -> Self {
    let Some(points) = Self::group_points(sigs) else {
      return Self::weighted_fold(sigs, weights);
    };
    let last = points
      .iter()
      .zip(weights)
      .rposition(|(point, weight)| !point.is_inf() && *weight != Fr::default());
    last.map_or_else(Self::default, |last| {
      let sum = Self::group(G2::sum_of_products(&points[..last], weights), Coord::Projc)
        .add(&sigs[last].mul(&weights[last].to_bendian()));
      if last + 1 < points.len().min(weights.len()) {
        sum.add(&Self::default())
      } else {
        sum
      }
    })
  }

  /// The signature `PrivateKey::SignG2` leaves (`privatekey.cpp:294-317`)
  /// for a hashed message and a secret key's stored bytes `k`, at most `r`:
  /// the product, `BASIC` as relic's multiplication leaves it, with blst's
  /// constant-time multiplication and compression, as
  /// [`BlsElem::mul_secret_value`] gives a key (BS11a-3 D34).
  pub(crate) fn sign_value(hashed: &G2, k: &[u8; 32]) -> BlsValue<G2, BLS_SIG_LEN> {
    let mut scalar = blst_ffi::scalar_from_bendian(k);
    let product = hashed.mul_scalar(&scalar.b, FR_BITS);
    scalar.b.zeroize();
    let basic = product.to_affine().compress();
    Self::group(product, Coord::Basic).into_value(basic)
  }
}

impl<K: BlsWirePoint<N>, const N: usize> Clone for BlsElem<K, N> {
  fn clone(&self) -> Self {
    Self(self.0.clone())
  }
}

impl<K: BlsWirePoint<N>, const N: usize> Debug for BlsElem<K, N> {
  fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
    write!(f, "BlsElem({:?})", self.0)
  }
}

/// The scale Lemma T' rebuilds a `PROJC` Group value with: one, or a
/// nonzero value the model target picks.
fn scale(lambda: u64) -> Fp {
  Fp::from_u64(lambda.max(1))
}

/// Lemma C: an Exotic G1 value as relic decoded it, from its basic bytes.
/// Off the curve, y is the sign bit as a raw Montgomery digit; the points
/// of order 3, (0, ±2), take their true y.
fn g1_exotic(basic: &[u8; BLS_PK_LEN]) -> Ep {
  let mut xb = *basic;
  xb[0] &= COORD_MASK;
  let x = Fp::from(&xb);
  let sign = basic[0] & FLAG_SIGN != 0;
  let y = if x == Fp::default() {
    let two = Fp::from_u64(2);
    if sign {
      -two
    } else {
      two
    }
  } else {
    Fp::from_raw_limbs([u64::from(sign), 0, 0, 0, 0, 0])
  };
  Ep::affine(x, y, Coord::Basic)
}

/// Lemma C for G2: off the curve relic leaves y = (0, 0).
fn g2_exotic(basic: &[u8; BLS_SIG_LEN]) -> Ep2 {
  let mut c1 = [0u8; 48];
  let mut c0 = [0u8; 48];
  c1.copy_from_slice(&basic[..48]);
  c0.copy_from_slice(&basic[48..]);
  c1[0] &= COORD_MASK;
  Ep2::affine(Fp2::new(Fp::from(&c0), Fp::from(&c1)), Fp2::default(), Coord::Basic)
}

/// Lemma T': a Group G1 value as relic's coordinates, a `PROJC` one scaled
/// by lambda. The `PROJC` infinity is (0, lambda, 0).
fn g1_rebuild(point: &G1, tag: Coord, lambda: u64) -> Ep {
  let l = scale(lambda);
  let a = point.to_affine();
  match (a.is_inf(), tag) {
    (true, Coord::Basic) => Ep::INFTY,
    (true, Coord::Projc) => Ep {
      x: Fp::default(),
      y: l,
      z: Fp::default(),
      coord: Coord::Projc,
    },
    (false, Coord::Basic) => Ep::affine(a.x(), a.y(), Coord::Basic),
    (false, Coord::Projc) => Ep {
      x: a.x() * l,
      y: a.y() * l,
      z: l,
      coord: Coord::Projc,
    },
  }
}

/// Lemma T' for G2, Jacobian: (lambda² x, lambda³ y, lambda); the `PROJC`
/// infinity is (0, 0, 0).
fn g2_rebuild(point: &G2, tag: Coord, lambda: u64) -> Ep2 {
  let l = Fp2::from(scale(lambda));
  let a = point.to_affine();
  match (a.is_inf(), tag) {
    (true, Coord::Basic) => Ep2::INFTY,
    (true, Coord::Projc) => Ep2 {
      coord: Coord::Projc,
      ..Ep2::INFTY
    },
    (false, Coord::Basic) => Ep2::affine(a.x(), a.y(), Coord::Basic),
    (false, Coord::Projc) => Ep2 {
      x: a.x() * l.square(),
      y: a.y() * l.square() * l,
      z: l,
      coord: Coord::Projc,
    },
  }
}

/// dashbls's basic `SerializeToArray` of a written G1 point
/// (`elements.cpp:178-198`): x with the compression flag and the sign.
fn g1_basic(written: Option<(Fp, bool)>) -> [u8; BLS_PK_LEN] {
  written.map_or_else(
    || G1::default_element().0,
    |(x, sign)| {
      let mut out = <[u8; 48]>::from(x);
      out[0] |= FLAG_HIGH | if sign { FLAG_SIGN } else { 0 };
      out
    },
  )
}

/// dashbls's basic `SerializeToArray` of a written G2 point
/// (`elements.cpp:400-436`): c1 then c0, the flags on c1's first byte.
fn g2_basic(written: Option<(Fp2, bool)>) -> [u8; BLS_SIG_LEN] {
  written.map_or_else(
    || G2::default_element().0,
    |(x, sign)| {
      let mut out = [0u8; BLS_SIG_LEN];
      out[..48].copy_from_slice(&<[u8; 48]>::from(x.c1()));
      out[48..].copy_from_slice(&<[u8; 48]>::from(x.c0()));
      out[0] |= FLAG_HIGH | if sign { FLAG_SIGN } else { 0 };
      out
    },
  )
}

/// The point an engine G1 value holds once normalized, as legacy decoding
/// would classify it: the curve's points but those of order 3 are
/// `OnCurve`, the rest `Exotic`. blst's affine identity is (0, 0), so a
/// finite (0, 0) is classified by hand.
fn g1_point(e: &Ep) -> BlsPoint<G1Affine> {
  if e.is_infty() {
    return BlsPoint::OnCurve(G1Affine::default());
  }
  let n = e.norm();
  let a = G1Affine::from_coords(n.x, n.y);
  if n.x != Fp::default() && a.on_curve() {
    BlsPoint::OnCurve(a)
  } else {
    BlsPoint::Exotic
  }
}

/// As [`g1_point`], for G2.
fn g2_point(e: &Ep2) -> BlsPoint<G2Affine> {
  if e.is_infty() {
    return BlsPoint::OnCurve(G2Affine::default());
  }
  let n = e.norm();
  let a = G2Affine::from_coords(n.x, n.y);
  if !(n.x.is_zero() && n.y.is_zero()) && a.on_curve() {
    BlsPoint::OnCurve(a)
  } else {
    BlsPoint::Exotic
  }
}

/// Group-against-Group `g1_cmp` is group equality (design §3.1).
fn g1_group_eq(p: &G1, _tp: Coord, q: &G1, _tq: Coord) -> bool {
  p.is_equal(q)
}

/// Group-against-Group `g2_cmp`: group equality, except that two `PROJC`
/// operands are compared by Jacobian cross-products, so a `PROJC` infinity
/// equals every `PROJC` value (`relic_ep2_cmp.c:51-63`; BS11a-3 D24).
fn g2_group_eq(p: &G2, tp: Coord, q: &G2, tq: Coord) -> bool {
  (tp == Coord::Projc && tq == Coord::Projc && (p.is_inf() || q.is_inf())) || p.is_equal(q)
}

/// Implements [`BlsElem`] and its conversions for one group.
macro_rules! impl_elem {
  (
    $group:ty, $affine:ty, $engine:ty, $len:expr,
    exotic: $exotic:ident, rebuild: $rebuild:ident, basic: $basic:ident,
    point: $point:ident, group_eq: $group_eq:ident $(,)?
  ) => {
    impl Default for BlsElem<$group, $len> {
      /// Core's default element, `set_infty`: (0, 0, 0), `BASIC`.
      fn default() -> Self {
        Self::group(<$group>::default(), Coord::Basic)
      }
    }

    impl BlsElem<$group, $len> {
      fn group(point: $group, tag: Coord) -> Self {
        Self(BlsArith::Group { point, tag })
      }

      /// relic's coordinates for the element; a Group value is rebuilt by
      /// Lemma T'.
      fn engine(&self, lambda: u64) -> $engine {
        match &self.0 {
          BlsArith::Group { point, tag } => $rebuild(point, *tag, lambda),
          BlsArith::Relic(e) => *e,
        }
      }

      /// A wrapper's element whatever its validity, Core's `impl`
      /// (design D66, BS11a-3 D8). A legacy-decoded point on the curve runs
      /// the subgroup test here unless [`BlsValue::resolve`] has.
      pub fn from_impl(value: &BlsValue<$group, $len>) -> Self {
        let (basic, point, repr) = value.parts();
        let tag = match repr {
          BlsRepr::Relic(e) => return Self(BlsArith::Relic(**e)),
          BlsRepr::Basic => Coord::Basic,
          BlsRepr::Projc => Coord::Projc,
        };
        Self::from_point(basic, point, tag)
      }

      /// The element a decoded point with basic bytes `basic` holds under
      /// `tag`.
      fn from_point(basic: &[u8; $len], point: &BlsPoint<$affine>, tag: Coord) -> Self {
        match point {
          BlsPoint::Usable(a) => Self::group(a.to_projective(), tag),
          BlsPoint::OnCurve(a) => {
            let p = a.to_projective();
            if p.in_subgroup() {
              Self::group(p, tag)
            } else {
              Self::off_subgroup(a, tag)
            }
          }
          BlsPoint::OffSubgroup(a) => Self::off_subgroup(a, tag),
          BlsPoint::Exotic => Self(BlsArith::Relic($exotic(basic))),
        }
      }

      /// A point on the curve outside the subgroup, which the engine holds.
      fn off_subgroup(a: &$affine, tag: Coord) -> Self {
        Self(BlsArith::Relic(<$engine>::affine(a.x(), a.y(), tag)))
      }

      /// The points of the elements, or `None` with an engine element among
      /// them.
      pub(crate) fn group_points(elements: &[Self]) -> Option<Vec<$affine>> {
        elements
          .iter()
          .map(|element| match &element.0 {
            BlsArith::Group { point, .. } => Some(point.to_affine()),
            BlsArith::Relic(_) => None,
          })
          .collect()
      }

      /// The elements added to the default one in order, by [`Self::add`].
      /// Group elements but the last finite one are summed at once. Adding
      /// that one, then the last of the infinities after it, leaves the tag
      /// the additions in order leave.
      pub(crate) fn sum(elements: &[Self]) -> Self {
        let Some(points) = Self::group_points(elements) else {
          return elements.iter().fold(Self::default(), |sum, element| sum.add(element));
        };
        let Some(last) = points.iter().rposition(|point| !point.is_inf()) else {
          return elements.last().cloned().unwrap_or_default();
        };
        let sum = Self::group(<$group>::sum_of(&points[..last]), Coord::Projc).add(&elements[last]);
        match elements[last + 1..].last() {
          Some(infinity) => sum.add(infinity),
          None => sum,
        }
      }

      /// Core's operations for a weighted sum, in turn.
      pub(crate) fn weighted_fold(elements: &[Self], weights: &[Fr]) -> Self {
        elements
          .iter()
          .zip(weights)
          .fold(Self::default(), |sum, (element, weight)| {
            sum.add(&element.mul(&weight.to_bendian()))
          })
      }

      /// The element as `NativeVerify` pairs it (BS11a-4 D1): a Group value
      /// on blst, otherwise relic's coordinates.
      pub(crate) fn into_operand(self) -> Operand<$affine, $engine> {
        match self.0 {
          BlsArith::Group { point, .. } => Operand::Group(point.to_affine()),
          BlsArith::Relic(e) => Operand::Engine(e),
        }
      }

      /// A wrapper's element whatever its validity, as `NativeVerify` pairs
      /// it: the point blst holds when it is in the subgroup, whatever the
      /// coordinates Core keeps for it, since relic normalizes before
      /// pairing; otherwise relic's coordinates. [`Operand::Group`] exactly
      /// when the element passes `IsValid`.
      pub(crate) fn pairing_operand(value: &BlsValue<$group, $len>) -> Operand<$affine, $engine> {
        match value.parts().1.usable() {
          Some(point) => Operand::Group(*point),
          None => Self::from_impl(value).into_operand(),
        }
      }

      /// `operator+` (`g*_add`). An infinite operand gives the other
      /// operand, tag included; two finite Group values give a `PROJC`
      /// sum.
      #[must_use]
      pub fn add(&self, other: &Self) -> Self {
        match (&self.0, &other.0) {
          (BlsArith::Group { point: p, .. }, BlsArith::Group { point: q, .. }) => {
            if p.is_inf() {
              other.clone()
            } else if q.is_inf() {
              self.clone()
            } else {
              Self::group(*p + *q, Coord::Projc)
            }
          }
          _ => Self(BlsArith::Relic(self.engine(1).add(&other.engine(1)))),
        }
      }

      /// `Negate` (`g*_neg`): an infinity becomes `set_infty`, `BASIC`;
      /// otherwise the tag is kept.
      #[must_use]
      pub fn neg(&self) -> Self {
        match &self.0 {
          BlsArith::Group { point, tag } => {
            if point.is_inf() {
              Self::default()
            } else {
              Self::group(-*point, *tag)
            }
          }
          BlsArith::Relic(e) => Self(BlsArith::Relic(e.neg())),
        }
      }

      /// `operator*` by the 32-byte big-endian scalar `k` (`g*_mul` of
      /// `bn_read_bin`), always `BASIC`. Core reduces k modulo r first
      /// unless it fits a digit.
      ///
      /// blst reads only the 64-bit words `k` fills, which halves the cost of
      /// an 8-byte batch weight.
      ///
      /// Variable-time on every element, so for public scalars and Core's
      /// single-use batch weights only; a secret key's product is the
      /// crate's `mul_secret_value` (BS11a-3 D34).
      #[must_use]
      pub fn mul(&self, k: &[u8; 32]) -> Self {
        let k = Bn::from_bendian(k);
        match &self.0 {
          BlsArith::Group { point, .. } => {
            let k = k.mod_r();
            if k.is_zero() || point.is_inf() {
              Self::default()
            } else {
              let nbits = k.bits().next_multiple_of(64).min(FR_BITS);
              Self::group(point.mul_scalar(&k.to_lendian(), nbits), Coord::Basic)
            }
          }
          BlsArith::Relic(e) => Self(BlsArith::Relic(e.mul(&k))),
        }
      }

      /// `operator==` (`g*_cmp`). It does not normalize, so it is not
      /// transitive: an infinity can equal points that differ from each
      /// other (BS11a-3 D24).
      pub fn core_eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
          (BlsArith::Group { point: p, tag: tp }, BlsArith::Group { point: q, tag: tq }) => $group_eq(p, *tp, q, *tq),
          _ => self.engine(1).cmp(&other.engine(1)),
        }
      }

      /// `IsValid`: an infinity is valid; any other element must lie on
      /// the curve and in the subgroup once normalized (BS11a-3 D13).
      pub fn is_valid(&self) -> bool {
        match &self.0 {
          BlsArith::Group { .. } => true,
          BlsArith::Relic(e) => {
            e.is_infty()
              || match $point(e) {
                BlsPoint::OnCurve(a) => a.to_projective().in_subgroup(),
                _ => false,
              }
          }
        }
      }

      /// `SerializeToArray(scheme == Legacy)`. Variable-time on every
      /// element, so not for a secret multiple (BS11a-3 D34).
      pub fn to_bytes(&self, scheme: BlsSchemeKind) -> [u8; $len] {
        <$group>::encode(&self.basic(), scheme)
      }

      fn basic(&self) -> [u8; $len] {
        $basic(self.engine(1).write_bin())
      }

      /// A valid wrapper holding the element, whose basic serialization is
      /// `basic`.
      fn into_value(self, basic: [u8; $len]) -> BlsValue<$group, $len> {
        match self.0 {
          BlsArith::Group { point, tag } => {
            let repr = match tag {
              Coord::Basic => BlsRepr::Basic,
              Coord::Projc => BlsRepr::Projc,
            };
            BlsValue::with_element(basic, BlsPoint::Usable(point.to_affine()), repr)
          }
          BlsArith::Relic(e) => BlsValue::with_element(basic, $point(&e), BlsRepr::Relic(Box::new(e))),
        }
      }

      /// The span `AggregateInsecure` (`schemes.cpp:176-192`): `None` for an
      /// empty span, otherwise the sum from the default element in order,
      /// of each wrapper's element whatever its validity (design D63).
      pub fn aggregate_insecure<'a, I>(values: I) -> Option<Self>
      where
        I: IntoIterator<Item = &'a BlsValue<$group, $len>>,
      {
        let elements: Vec<Self> = values.into_iter().map(Self::from_impl).collect();
        (!elements.is_empty()).then(|| Self::sum(&elements))
      }

      /// The element rebuilt into the engine, a `PROJC` Group value scaled
      /// by `lambda` (zero reads as one). For the model target.
      #[doc(hidden)]
      #[must_use]
      pub fn __to_relic(&self, lambda: u64) -> Self {
        Self(BlsArith::Relic(self.engine(lambda)))
      }

      /// relic's shape of the element. For the model target.
      #[doc(hidden)]
      pub fn __shape(&self) -> BlsShape {
        let e = self.engine(1);
        BlsShape {
          projc: e.coord == Coord::Projc,
          zero: [e.x == Default::default(), e.y == Default::default(), e.is_infty()],
        }
      }

      /// Whether the element is held in relic's coordinates.
      #[doc(hidden)]
      pub fn __is_relic(&self) -> bool {
        matches!(self.0, BlsArith::Relic(_))
      }
    }

    /// A valid wrapper holding the element, as `AggregateInsecure` and an
    /// in-place operation's success leave it (BS11a-3 D9). Its
    /// serialization is variable-time, so it is for public scalars' products
    /// (BS11a-3 D34).
    impl From<BlsElem<$group, $len>> for BlsValue<$group, $len> {
      fn from(elem: BlsElem<$group, $len>) -> Self {
        let basic = elem.basic();
        elem.into_value(basic)
      }
    }

    impl BlsValue<$group, $len> {
      /// Core's wrapper `operator==`: the same validity, then
      /// [`BlsElem::core_eq`] of the elements. It is not transitive, unlike
      /// `==`, which compares the validity, serialized bytes and held point
      /// and is finer than Core's container key, the serialization's
      /// `GetHash()` (BS11a-3 D25).
      pub fn core_eq(&self, other: &Self) -> bool {
        self.is_valid() == other.is_valid()
          && BlsElem::<$group, $len>::from_impl(self).core_eq(&BlsElem::<$group, $len>::from_impl(other))
      }
    }
  };
}

impl_elem!(
  G1, G1Affine, Ep, BLS_PK_LEN,
  exotic: g1_exotic, rebuild: g1_rebuild, basic: g1_basic, point: g1_point, group_eq: g1_group_eq,
);
impl_elem!(
  G2, G2Affine, Ep2, BLS_SIG_LEN,
  exotic: g2_exotic, rebuild: g2_rebuild, basic: g2_basic, point: g2_point, group_eq: g2_group_eq,
);

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::super::tests::{G1_OFF_SUBGROUP_CHIA, G2_OFF_SUBGROUP_CHIA, GROUP_ORDER};
  use super::*;

  use hex_conservative::hex;

  type Pk = BlsElem<G1, BLS_PK_LEN>;
  type Sig = BlsElem<G2, BLS_SIG_LEN>;
  type PkValue = BlsValue<G1, BLS_PK_LEN>;
  type SigValue = BlsValue<G2, BLS_SIG_LEN>;

  const LEGACY: BlsSchemeKind = BlsSchemeKind::Legacy;
  const BASIC: BlsSchemeKind = BlsSchemeKind::Basic;

  /// Two G1 x off the curve whose legacy keys with the sign bit clear
  /// (y = 0 by Lemma C) sum to relic's (0, 0, 0) `PROJC`; found with the
  /// probe `/work/scratch/bs11a-3/probe/zz.c` against Core's relic, which
  /// also printed `ep_cmp` = EQ against the generator.
  const ZZ_X1: [u8; 48] =
    hex!("00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001e");
  const ZZ_X2: [u8; 48] =
    hex!("15248e0fa7fb53ac007285570b6877260dc7f6e9e293c4f27734bc697f11ea88376dfaebe9096bf05858dbcf966cb9d6");

  fn scalar(k: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&k.to_be_bytes());
    out
  }

  fn g1() -> Pk {
    Pk::group(G1::generator(), Coord::Basic)
  }

  fn g2() -> Sig {
    Sig::group(G2::generator(), Coord::Basic)
  }

  /// Random lists [`Pk::weighted_sum`] is compared on.
  const RANDOM_LISTS: u64 = 40;

  /// Whether [`Pk::weighted_sum`] gives what Core's fold gives. With an engine
  /// element both are that fold, so only the route is checked.
  fn same_sum(keys: &[Pk], weights: &[Fr]) -> bool {
    let fold = keys
      .iter()
      .zip(weights)
      .fold(Pk::default(), |sum, (key, t)| sum.add(&key.mul(&t.to_bendian())))
      .into_operand();
    match (Pk::weighted_operand(keys, weights), fold) {
      (Operand::Group(got), Operand::Group(want)) => got == want,
      (Operand::Engine(got), Operand::Engine(want)) => got.cmp(&want),
      _ => false,
    }
  }

  /// [`Pk::weighted_sum`] against Core's fold, on each of blst's paths by
  /// count (one point, a table below 32, buckets) and with an infinity, a
  /// repeated key, a key and its negation, equal and zero weights, and an
  /// engine element.
  #[test]
  fn weighted_sum_is_cores_fold() {
    let check = |keys: &[Pk], weights: &[Fr], note: &str| assert!(same_sum(keys, weights), "{note}");
    let key = |i: u64| g1().mul(&[i as u8 + 1; 32]);
    let weight = |i: u64| Fr::from_bendian_mod(&[(i as u8).wrapping_mul(37) ^ 0xf5; 32]);
    check(&[key(0)], &[Fr::default()], "one key, a zero weight");
    check(&[key(0), key(1), key(2)], &[weight(0), weight(1)], "a weight short");
    check(&[key(0)], &[weight(0), weight(1)], "a key short");
    for n in [0, 1, 2, 3, 16, 30, 31, 32, 33, 100, 200] {
      let mut keys: Vec<Pk> = (0..n).map(key).collect();
      let mut weights: Vec<Fr> = (0..n).map(weight).collect();
      check(&keys, &weights, &format!("{n} keys"));
      if n < 3 {
        continue;
      }
      keys[1] = keys[0].clone();
      weights[1] = weights[0];
      check(&keys, &weights, &format!("{n} keys, one repeated"));
      keys[1] = keys[0].neg();
      check(&keys, &weights, &format!("{n} keys, one negated"));
      check(&keys[..2], &weights[..2], "a key and its negation");
      keys[2] = Pk::default();
      weights[0] = Fr::default();
      check(&keys, &weights, &format!("{n} keys, an infinity and a zero weight"));
      check(&keys[2..3], &weights[2..3], "an infinity alone");
      let both: Vec<Pk> = (0..n).flat_map(|i| [key(i), key(i).neg()]).collect();
      let twice: Vec<Fr> = (0..n).flat_map(|i| [weight(i); 2]).collect();
      check(&both, &twice, &format!("{n} keys and their negations"));
      keys[1] = Pk::from_impl(&legacy_pk(&G1_OFF_SUBGROUP_CHIA));
      assert!(matches!(keys[1].0, BlsArith::Relic(_)));
      check(&keys, &weights, &format!("{n} keys, one outside the subgroup"));
    }
  }

  /// Random elements and weights for the sums: elements as decoded and as
  /// sums with a `z` other than one, and now and then an infinity of either
  /// tag, a repeated or negated element, a zero or small weight, and, where
  /// `engine` says so, an engine element.
  macro_rules! random_list {
    ($name:ident, $elem:ty, $generator:ident, $engine:expr) => {
      fn $name(draw: &mut impl FnMut() -> u64, len: u64, engine: bool) -> (Vec<$elem>, Vec<Fr>) {
        let mut elements: Vec<$elem> = Vec::new();
        let mut weights = Vec::new();
        for _ in 0..len {
          let mut wide = [0u8; 32];
          for chunk in wide.chunks_exact_mut(8) {
            chunk.copy_from_slice(&draw().to_be_bytes());
          }
          let earlier = elements.get(draw() as usize % elements.len().max(1)).cloned();
          elements.push(match (draw() % 24, earlier) {
            (0, _) => <$elem>::default(),
            (1, Some(element)) => element,
            (2, Some(element)) => element.neg(),
            (3, Some(element)) => element.add(&element.neg()),
            (4..=8, Some(element)) => element.add(&$generator().mul(&wide)),
            (9, _) if engine => $engine,
            _ => $generator().mul(&wide),
          });
          wide.rotate_left(5);
          let short = draw() % 32;
          weights.push(match draw() % 24 {
            0 => Fr::default(),
            1 => Fr::from(draw() % 3),
            2..=4 => {
              wide[..short as usize].fill(0);
              Fr::from_bendian_mod(&wide)
            }
            _ => Fr::from_bendian_mod(&wide),
          });
        }
        (elements, weights)
      }
    };
  }

  random_list!(random_keys, Pk, g1, Pk::from_impl(&legacy_pk(&G1_OFF_SUBGROUP_CHIA)));
  random_list!(
    random_sigs,
    Sig,
    g2,
    Sig::from_impl(&SigValue::from_canonical(&G2_OFF_SUBGROUP_CHIA, LEGACY).unwrap_or_else(SigValue::invalid))
  );

  fn draws(mut seed: u64) -> impl FnMut() -> u64 {
    move || {
      seed ^= seed << 13;
      seed ^= seed >> 7;
      seed ^= seed << 17;
      seed
    }
  }

  /// The same element held the same way, the tag included.
  macro_rules! assert_same {
    ($got:expr, $want:expr, $($note:tt)+) => {
      let (got, want) = ($got, $want);
      let same = match (&got.0, &want.0) {
        (BlsArith::Group { point: p, tag: tp }, BlsArith::Group { point: q, tag: tq }) => p.is_equal(q) && tp == tq,
        (BlsArith::Relic(p), BlsArith::Relic(q)) => p.cmp(q) && got.__shape() == want.__shape(),
        _ => false,
      };
      assert!(same, "{}: {got:?}, not {want:?}", format!($($note)+));
    };
  }

  /// Core's fold of weighted elements, written out.
  macro_rules! weighted_in_turn {
    ($elem:ty, $elements:expr, $weights:expr) => {
      $elements
        .iter()
        .zip($weights)
        .fold(<$elem>::default(), |sum, (element, w)| {
          sum.add(&element.mul(&w.to_bendian()))
        })
    };
  }

  /// Every sum taken at once against Core's operations in turn, on random
  /// lists. In three rounds of four every weight is cut to 16, 8 or 1 byte.
  #[test]
  fn sums_are_cores_folds_on_random_lists() {
    let draw = &mut draws(0x9e37_79b9_7f4a_7c15);
    let (mut long_g1, mut long_g2) = (BTreeSet::new(), BTreeSet::new());
    for round in 0..RANDOM_LISTS {
      let len = if round % 5 == 0 { draw() % 4 } else { 1 + draw() % 70 };
      let width = [32, 16, 8, 1][round as usize / 4 % 4];
      let cut = |weights: Vec<Fr>| -> Vec<Fr> {
        let cut = |weight: &Fr| {
          let mut bytes = weight.to_bendian();
          bytes[..32 - width].fill(0);
          Fr::from_bendian_mod(&bytes)
        };
        weights.iter().map(cut).collect()
      };
      let (keys, weights) = random_keys(draw, len, round % 4 == 0);
      let weights = cut(weights);
      let finite = |points: Vec<G1Affine>| points.iter().filter(|point| !point.is_inf()).count();
      if Pk::group_points(&keys).map(finite) > Some(33) {
        long_g1.insert(width);
      }
      assert!(same_sum(&keys, &weights), "round {round}: {keys:?}");
      let fold = keys.iter().fold(Pk::default(), |sum, key| sum.add(key));
      assert_same!(Pk::sum(&keys), fold, "round {round}, sum of keys");
      if let Some((last, rest)) = keys.split_last() {
        for x in weights.iter().take(3).chain([&Fr::from(1)]) {
          let horner = rest
            .iter()
            .rev()
            .fold(last.clone(), |y, c| y.mul(&x.to_bendian()).add(c));
          assert_same!(Pk::evaluate(&keys, x), horner, "round {round}, polynomial at {x:?}");
        }
      }

      let (sigs, weights) = random_sigs(draw, len, round % 4 == 1);
      let weights = cut(weights);
      let finite = |points: Vec<G2Affine>| points.iter().filter(|point| !point.is_inf()).count();
      if Sig::group_points(&sigs).map(finite) > Some(33) {
        long_g2.insert(width);
      }
      let fold = sigs.iter().fold(Sig::default(), |sum, sig| sum.add(sig));
      assert_same!(Sig::sum(&sigs), fold, "round {round}, sum of signatures");
      let fold = weighted_in_turn!(Sig, sigs, &weights);
      assert_same!(
        Sig::weighted_sum(&sigs, &weights),
        fold,
        "round {round}, weighted signatures"
      );
    }
    assert_eq!((long_g1.len(), long_g2.len()), (4, 4), "{long_g1:?} {long_g2:?}");
  }

  /// The tags of short sums that pass through an infinity.
  #[test]
  fn sums_through_infinity_keep_cores_tag() {
    let (key, sig) = (g1(), g2());
    let (nil, one) = (Fr::default(), Fr::from(1));
    let keys = [&key, &key.neg(), &key.add(&key.neg()), &Pk::default(), &key.add(&key)].map(Pk::clone);
    let sigs = [&sig, &sig.neg(), &sig.add(&sig.neg()), &Sig::default(), &sig.add(&sig)].map(Sig::clone);
    for code in 0..5usize.pow(4) {
      let picks = [code % 5, code / 5 % 5, code / 25 % 5, code / 125];
      for len in 0..=4 {
        let list: Vec<Pk> = picks[..len].iter().map(|i| keys[*i].clone()).collect();
        let fold = list.iter().fold(Pk::default(), |sum, key| sum.add(key));
        assert_same!(Pk::sum(&list), fold, "keys {:?}", &picks[..len]);
        for x in [nil, one, Fr::from(2)] {
          let horner = list
            .iter()
            .rev()
            .fold(Pk::default(), |y, c| y.mul(&x.to_bendian()).add(c));
          assert_same!(
            Pk::evaluate(&list, &x),
            horner,
            "polynomial {:?} at {x:?}",
            &picks[..len]
          );
        }
        assert!(same_sum(&list, &[one; 4]), "weighted keys {:?}", &picks[..len]);
        let list: Vec<Sig> = picks[..len].iter().map(|i| sigs[*i].clone()).collect();
        let fold = list.iter().fold(Sig::default(), |sum, sig| sum.add(sig));
        assert_same!(Sig::sum(&list), fold, "signatures {:?}", &picks[..len]);
        for weights in [[one; 4], [one, one, nil, one], [one, one, one, nil]] {
          let fold = weighted_in_turn!(Sig, list, &weights);
          assert_same!(Sig::weighted_sum(&list, &weights), fold, "weighted {:?}", &picks[..len]);
        }
      }
    }
  }

  /// A product by a scalar of each length against blst's product over the
  /// whole width.
  #[test]
  fn mul_reads_the_whole_scalar() {
    for len in 1..=32 {
      let mut k = [0u8; 32];
      k[32 - len..].fill(0xa7);
      let scalar = Fr::from_bendian_mod(&k).to_lendian();
      let whole = G1::generator().mul_scalar(&scalar[..], FR_BITS);
      assert!(g1().mul(&k).core_eq(&Pk::group(whole, Coord::Basic)), "{len} bytes");
      let whole = G2::generator().mul_scalar(&scalar[..], FR_BITS);
      assert!(g2().mul(&k).core_eq(&Sig::group(whole, Coord::Basic)), "{len} bytes");
    }
  }

  fn legacy_pk(bytes: &[u8; 48]) -> PkValue {
    PkValue::from_canonical(bytes, LEGACY).unwrap_or_else(PkValue::invalid)
  }

  /// Every observable of `a` on blst equals the engine's for its rebuild
  /// under the scale `lambda`, and the engine copy equals it under Core's
  /// `==`.
  fn assert_engine_agrees<K: BlsWirePoint<N>, const N: usize>(
    a: &BlsElem<K, N>,
    relic: &BlsElem<K, N>,
    bytes: impl Fn(&BlsElem<K, N>, BlsSchemeKind) -> [u8; N],
    valid: impl Fn(&BlsElem<K, N>) -> bool,
    eq: impl Fn(&BlsElem<K, N>, &BlsElem<K, N>) -> bool,
  ) {
    for scheme in [LEGACY, BASIC] {
      assert_eq!(bytes(a, scheme), bytes(relic, scheme));
    }
    assert_eq!(valid(a), valid(relic));
    assert!(eq(a, relic) && eq(relic, a));
  }

  #[test]
  fn default_is_basic_infinity() {
    let d = Pk::default();
    assert_eq!(d.to_bytes(LEGACY)[0], 0xc0);
    assert_eq!(d.to_bytes(BASIC), G1::default_element().0);
    assert!(d.is_valid());
    assert_eq!(
      d.__shape(),
      BlsShape {
        projc: false,
        zero: [true; 3]
      }
    );
    assert!(Pk::from_impl(&PkValue::invalid()).core_eq(&d));
    assert_eq!(
      Sig::default().__shape(),
      BlsShape {
        projc: false,
        zero: [true; 3]
      }
    );
  }

  #[test]
  fn group_operations_match_the_engine_under_every_scale() {
    let g = g1();
    let two = g.add(&g);
    let values = [
      Pk::default(),
      g.clone(),
      two.clone(),
      two.add(&g),
      g.add(&g.neg()),
      g.add(&g.neg()).neg(),
      g.mul(&scalar(7)),
      g.mul(&GROUP_ORDER),
      two.neg(),
    ];
    for a in &values {
      for b in &values {
        for lambda in [1, 2, 0xdead_beef] {
          let (ra, rb) = (a.__to_relic(lambda), b.__to_relic(lambda + 1));
          assert_eq!(a.__shape(), ra.__shape());
          let pairs = [
            (a.add(b), ra.add(&rb)),
            (a.neg(), ra.neg()),
            (a.mul(&scalar(5)), ra.mul(&scalar(5))),
          ];
          for (group, engine) in &pairs {
            assert!(!group.__is_relic() && engine.__is_relic());
            assert_eq!(group.__shape().projc, engine.__shape().projc);
            assert_eq!(group.__shape().zero[2], engine.__shape().zero[2]);
            assert_engine_agrees(group, engine, Pk::to_bytes, Pk::is_valid, Pk::core_eq);
          }
          assert_eq!(a.core_eq(b), ra.core_eq(&rb), "{a:?} {b:?}");
        }
      }
    }
  }

  #[test]
  fn g2_group_operations_match_the_engine() {
    let g = g2();
    let two = g.add(&g);
    let values = [
      Sig::default(),
      g.clone(),
      two.clone(),
      two.add(&g),
      g.add(&g.neg()),
      g.mul(&scalar(3)),
    ];
    for a in &values {
      for b in &values {
        let (ra, rb) = (a.__to_relic(3), b.__to_relic(5));
        assert_eq!(a.__shape(), ra.__shape());
        for (group, engine) in [
          (a.add(b), ra.add(&rb)),
          (a.neg(), ra.neg()),
          (a.mul(&scalar(9)), ra.mul(&scalar(9))),
        ] {
          assert_eq!(group.__shape().projc, engine.__shape().projc);
          assert_engine_agrees(&group, &engine, Sig::to_bytes, Sig::is_valid, Sig::core_eq);
        }
        assert_eq!(a.core_eq(b), ra.core_eq(&rb), "{a:?} {b:?}");
      }
    }
  }

  #[test]
  fn tags_follow_cores_relic() {
    let g = g1();
    let sum = g.add(&g);
    assert!(sum.__shape().projc);
    // P + (-P) is the PROJC infinity; its negation is set_infty.
    let zero = g.add(&g.neg());
    assert_eq!(
      zero.__shape(),
      BlsShape {
        projc: true,
        zero: [true, false, true]
      }
    );
    assert_eq!(zero.neg().__shape(), Pk::default().__shape());
    // Adding the infinity copies the other operand's tag.
    assert!(zero.add(&sum).__shape().projc);
    assert!(!Pk::default().add(&g).__shape().projc);
    // Multiplication always normalizes.
    assert!(!sum.mul(&scalar(3)).__shape().projc);
    assert_eq!(sum.mul(&GROUP_ORDER).__shape(), Pk::default().__shape());
    let s = g2();
    assert_eq!(
      s.add(&s.neg()).__shape(),
      BlsShape {
        projc: true,
        zero: [true; 3]
      }
    );
  }

  #[test]
  fn g2_projc_infinity_equals_every_projc_value() {
    // relic_ep2_cmp.c:51-63 cross-multiplies by z, which is zero.
    let g = g2();
    let zero = g.add(&g.neg());
    let three = g.add(&g).add(&g);
    assert!(zero.core_eq(&three) && three.core_eq(&zero));
    assert!(!zero.core_eq(&g));
    assert!(zero.core_eq(&Sig::default()));
    // In G1 the PROJC infinity (0, y, 0) does not.
    let h = g1();
    let hz = h.add(&h.neg());
    assert!(!hz.core_eq(&h.add(&h).add(&h)));
    // Serialization still tells them apart, and so does `==`.
    let (zv, tv) = (SigValue::from(zero), SigValue::from(three));
    assert!(zv.core_eq(&tv));
    assert_ne!(zv, tv);
  }

  #[test]
  fn engine_points_are_classed_as_legacy_decoding_would() {
    let (one, two) = (Fp::from_u64(1), Fp::from_u64(2));
    assert!(matches!(g1_point(&Ep::INFTY), BlsPoint::OnCurve(_)));
    assert!(matches!(g1_point(&g1().engine(1)), BlsPoint::OnCurve(_)));
    assert!(matches!(
      g1_point(&Ep::affine(one, one, Coord::Basic)),
      BlsPoint::Exotic
    ));
    // (0, 2) is on the curve, of order 3.
    assert!(matches!(
      g1_point(&Ep::affine(Fp::default(), two, Coord::Basic)),
      BlsPoint::Exotic
    ));
    assert!(matches!(g2_point(&g2().engine(1)), BlsPoint::OnCurve(_)));
    let (one, zero) = (Fp2::from(one), Fp2::default());
    assert!(matches!(
      g2_point(&Ep2::affine(one, one, Coord::Basic)),
      BlsPoint::Exotic
    ));
    assert!(matches!(
      g2_point(&Ep2::affine(zero, zero, Coord::Basic)),
      BlsPoint::Exotic
    ));
  }

  #[test]
  fn secret_products_serialize_as_the_engine_does() {
    let mut r_minus_one = GROUP_ORDER;
    r_minus_one[31] -= 1;
    for k in [scalar(1), scalar(7), r_minus_one, GROUP_ORDER] {
      let p = g1().mul_secret(&k);
      assert!(!p.__is_relic());
      assert_eq!(p.secret_basic(), p.to_bytes(BASIC));
    }
    let e = Pk::from_impl(&legacy_pk(&G1_OFF_SUBGROUP_CHIA)).mul_secret(&scalar(7));
    assert!(e.__is_relic());
    assert_eq!(e.secret_basic(), e.to_bytes(BASIC));
  }

  /// The constant-time DH wrapper is the `From` wrapper of `mul`'s product,
  /// on Group keys (`BASIC`, `PROJC` and the infinity) and on off-subgroup
  /// and Exotic ones.
  #[test]
  fn secret_values_are_the_products_wrappers() {
    let mut r_minus_one = GROUP_ORDER;
    r_minus_one[31] -= 1;
    let keys = [
      g1(),
      g1().add(&g1()),
      Pk::default(),
      Pk::from_impl(&legacy_pk(&G1_OFF_SUBGROUP_CHIA)),
      Pk::from_impl(&legacy_pk(&ZZ_X1)),
    ];
    assert!(keys[3].__is_relic() && keys[4].__is_relic());
    for pk in &keys {
      for k in [scalar(0), scalar(1), scalar(7), r_minus_one, GROUP_ORDER] {
        let ct = pk.mul_secret_value(&k);
        let vt = PkValue::from(pk.mul(&k));
        assert_eq!(ct, vt);
        assert_eq!(
          core::mem::discriminant(ct.parts().2),
          core::mem::discriminant(vt.parts().2)
        );
        assert!(ct.is_valid() && ct.core_eq(&vt));
        assert_eq!(ct.to_bytes(LEGACY), vt.to_bytes(LEGACY));
        assert_eq!(ct.to_bytes(BASIC), vt.to_bytes(BASIC));
      }
    }
  }

  #[test]
  fn debug_names_the_representation() {
    assert!(format!("{:?}", g1()).starts_with("BlsElem(Group"));
    assert!(format!(
      "{:?}",
      Sig::from_impl(&SigValue::from_canonical(&G2_OFF_SUBGROUP_CHIA, LEGACY).unwrap_or_else(SigValue::invalid))
    )
    .starts_with("BlsElem(Relic"));
  }

  #[test]
  fn crafted_off_curve_keys_sum_to_an_element_equal_to_everything() {
    let a = Pk::from_impl(&legacy_pk(&ZZ_X1));
    let b = Pk::from_impl(&legacy_pk(&ZZ_X2));
    assert!(a.__is_relic() && b.__is_relic());
    let z = a.add(&b);
    assert_eq!(
      z.__shape(),
      BlsShape {
        projc: true,
        zero: [true; 3]
      }
    );
    assert!(z.core_eq(&g1()) && g1().core_eq(&z));
    assert!(z.core_eq(&g1().add(&g1())));
    assert!(z.is_valid());
    assert_eq!(z.to_bytes(LEGACY), Pk::default().to_bytes(LEGACY));
  }

  #[test]
  fn decoded_values_rebuild_as_core_decoded_them() {
    // On the curve, outside the subgroup: (x, y, 1) in the engine.
    let v = legacy_pk(&G1_OFF_SUBGROUP_CHIA);
    assert!(v.is_valid());
    let e = Pk::from_impl(&v);
    assert!(e.__is_relic());
    assert!(!e.is_valid());
    assert_eq!(e.to_bytes(LEGACY), G1_OFF_SUBGROUP_CHIA);
    let s = Sig::from_impl(&SigValue::from_canonical(&G2_OFF_SUBGROUP_CHIA, LEGACY).unwrap_or_else(SigValue::invalid));
    assert!(s.__is_relic() && !s.is_valid());
    assert_eq!(s.to_bytes(LEGACY), G2_OFF_SUBGROUP_CHIA);
    // Off the curve: Lemma C's y round-trips both sign bits.
    for x in [ZZ_X1, ZZ_X2] {
      let mut signed = x;
      signed[0] |= 0x80;
      for bytes in [x, signed] {
        let e = Pk::from_impl(&legacy_pk(&bytes));
        assert!(e.__is_relic());
        assert_eq!(e.to_bytes(LEGACY), bytes);
        assert!(!e.is_valid());
        assert!(e.core_eq(&e.clone()));
      }
    }
    // A usable key stays on blst.
    let g = G1::generator().to_affine().compress();
    let u = Pk::from_impl(&PkValue::from_canonical(&g, BASIC).unwrap_or_else(PkValue::invalid));
    assert!(!u.__is_relic());
    assert!(u.core_eq(&g1()));
  }

  #[test]
  fn values_keep_the_element_they_are_given() {
    let exotic = Pk::from_impl(&legacy_pk(&ZZ_X2));
    for e in [
      g1().add(&g1()),
      g1().add(&g1().neg()),
      exotic.clone(),
      exotic.mul(&scalar(3)),
      exotic.add(&g1()),
    ] {
      let v = PkValue::from(e.clone());
      assert!(v.is_valid());
      let back = Pk::from_impl(&v);
      assert_eq!(back.__shape(), e.__shape());
      assert_eq!(back.__is_relic(), e.__is_relic());
      for scheme in [LEGACY, BASIC] {
        assert_eq!(v.to_bytes(scheme), e.to_bytes(scheme));
      }
      assert!(v.core_eq(&v.clone()) || !e.core_eq(&e));
    }
    // An invalid wrapper's element still takes part.
    let mut inv = PkValue::from(g1());
    inv.invalidate();
    assert!(Pk::from_impl(&inv).core_eq(&g1()));
    assert!(!inv.core_eq(&PkValue::from(g1())));
  }

  #[test]
  fn aggregate_insecure_folds_from_the_default_element() {
    assert!(Pk::aggregate_insecure(core::iter::empty()).is_none());
    let sum = g1().add(&g1());
    let values = [PkValue::from(g1()), PkValue::from(sum.clone())];
    let one = Pk::aggregate_insecure(&values[1..]);
    // The first addition copies its operand, tag included.
    assert!(one.as_ref().is_some_and(|e| e.__shape().projc && e.core_eq(&sum)));
    let all = Pk::aggregate_insecure(&values);
    assert!(all.is_some_and(|e| e.core_eq(&g1().mul(&scalar(3)))));
    // Invalid inputs contribute their element.
    assert!(Pk::aggregate_insecure(&[PkValue::invalid()]).is_some_and(|e| e.core_eq(&Pk::default())));
  }

  #[test]
  fn multiplication_reduces_long_scalars() {
    let g = g1();
    let mut r_plus_two = GROUP_ORDER;
    r_plus_two[31] += 2;
    assert!(g.mul(&r_plus_two).core_eq(&g.mul(&scalar(2))));
    // Outside the subgroup too: g1_mul reduces a long scalar modulo r
    // before the GLV path, so r gives set_infty although [r]P is not the
    // identity there.
    let exotic = Pk::from_impl(&legacy_pk(&G1_OFF_SUBGROUP_CHIA));
    assert!(exotic.mul(&r_plus_two).core_eq(&exotic.mul(&scalar(2))));
    assert_eq!(exotic.mul(&GROUP_ORDER).__shape(), Pk::default().__shape());
    let mut r_minus_one = GROUP_ORDER;
    r_minus_one[31] -= 1;
    assert!(!exotic.mul(&r_minus_one).core_eq(&exotic.neg()));
  }

  /// A secret key's bytes multiply as `mul` does, `r` included, on blst
  /// and in the engine.
  #[test]
  fn secret_multiplication_is_mul() {
    let exotic = Pk::from_impl(&legacy_pk(&G1_OFF_SUBGROUP_CHIA));
    let mut r_minus_one = GROUP_ORDER;
    r_minus_one[31] -= 1;
    for a in [g1(), g1().mul(&scalar(7)).add(&g1()), Pk::default(), exotic] {
      for k in [scalar(1), scalar(3), [0x5a; 32], r_minus_one, GROUP_ORDER] {
        let (secret, public) = (a.mul_secret(&k), a.mul(&k));
        assert!(secret.core_eq(&public));
        assert_eq!(secret.__shape(), public.__shape());
        assert_eq!(secret.to_bytes(BASIC), public.to_bytes(BASIC));
      }
    }
  }

  /// BL-399: `VerifySecure` reads each key back from its bytes. The
  /// order-3 point (0, 2) writes all-zero legacy bytes, which no wrapper
  /// decodes, and reads back as itself under the legacy flag and as nothing
  /// under the basic one. Engine results off the curve read back as their
  /// bytes decode, some on the curve; a subgroup key reads back as itself.
  #[test]
  fn redecode_reads_back_what_relic_wrote() {
    let mut order3 = [0u8; 48];
    order3[0] = 0x80;
    let minus = Pk::from_impl(&legacy_pk(&order3));
    let plus = minus.neg();
    let plus_value = PkValue::from(plus.clone());
    assert_eq!(plus_value.to_bytes(LEGACY), [0u8; 48]);
    assert!(PkValue::from_canonical(&[0u8; 48], LEGACY).is_none());
    let back = Pk::redecode(&plus_value, LEGACY).unwrap();
    assert!(back.core_eq(&plus) && !back.core_eq(&minus));
    assert!(Pk::redecode(&plus_value, BASIC).is_none());

    // relic's mixed addition of (x, 0) and a subgroup Q with x_Q = -2x has
    // X = 0 and a y other than ±2: its legacy bytes are zero but for the
    // sign, and it reads back as (0, 2) or (0, -2).
    for k in 1..=3 {
      let g = g1().mul(&scalar(k));
      for q in [g.clone(), g.neg()] {
        let p = Ep {
          x: -q.engine(1).norm().x,
          y: Fp::default(),
          z: Fp::from_u64(2),
          coord: Coord::Projc,
        };
        let sum = BlsElem::<G1, BLS_PK_LEN>(BlsArith::Relic(p.norm())).add(&q);
        let value = PkValue::from(sum.clone());
        let bytes = value.to_bytes(LEGACY);
        assert!(bytes[0] & 0x7f == 0 && bytes[1..] == [0u8; 47], "k = {k}");
        let want = if bytes[0] == 0 { &plus } else { &minus };
        assert!(!sum.core_eq(want), "k = {k}");
        assert!(Pk::redecode(&value, LEGACY).unwrap().core_eq(want), "k = {k}");
      }
    }

    let off = Pk::from_impl(&legacy_pk(&ZZ_X1));
    let mut on_curve = 0;
    for k in 1..=64 {
      let value = PkValue::from(off.add(&g1().mul(&scalar(k))));
      assert!(matches!(value.parts().1, BlsPoint::Exotic));
      let bytes = value.to_bytes(LEGACY);
      let decoded = legacy_pk(&bytes);
      on_curve += usize::from(matches!(decoded.parts().1, BlsPoint::OnCurve(_)));
      let back = Pk::redecode(&value, LEGACY).unwrap();
      assert!(back.core_eq(&Pk::from_impl(&decoded)), "k = {k}");
      assert!(!back.__shape().projc);
      let basic = PkValue::from_canonical(&value.to_bytes(BASIC), BASIC).map(|v| Pk::from_impl(&v));
      match (Pk::redecode(&value, BASIC), basic) {
        (Some(back), Some(want)) => assert!(back.core_eq(&want), "k = {k}"),
        (back, want) => assert_eq!(back.is_some(), want.is_some(), "k = {k}"),
      }
    }
    assert!(0 < on_curve && on_curve < 64, "{on_curve} of 64 read back on the curve");

    let g = PkValue::from(g1());
    for flag in [LEGACY, BASIC] {
      let back = Pk::redecode(&g, flag).unwrap();
      assert!(back.core_eq(&g1()) && !back.__is_relic());
    }
  }
}
