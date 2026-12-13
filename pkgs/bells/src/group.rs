//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Groups G1 and G2 of a BLS24 curve.

use crate::curve::{CurveSpec, Projective};
use crate::encoding;
use crate::error::Error;
use crate::field::Fr;
use crate::params::{BaseField, Bls24Params, Twist};
use crate::tower::{frobenius_w_powers, Fp4};

use ff::Field;
use group::prime::PrimeGroup;
use group::{Group, GroupEncoding};
use rand_core::TryRng;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};
use zeroize::Zeroizing;

use core::fmt::{Debug, Formatter, Result as FmtResult};
use core::marker::PhantomData;
use core::ops::{Add, Mul, MulAssign, Neg};

/// The curve over the base field of `P`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct G1Curve<P>(PhantomData<P>);

impl<P: Bls24Params> G1Curve<P> {
  /// `clear_cofactor` for `h_eff = 1 - x0`.
  ///
  /// # References
  ///
  /// - Section 7, "Clearing the Cofactor", RFC 9380 <https://datatracker.ietf.org/doc/rfc9380>
  pub(crate) fn clear_cofactor(point: &Projective<Self>) -> Projective<Self> {
    point.add_vartime(&point.mul_vartime(P::SEED).neg())
  }
}

impl<P: Bls24Params> CurveSpec for G1Curve<P> {
  type Base = P::Fp;
  type Scalar = P::Fr;
  type Repr = P::G1Repr;

  const B: P::Fp = P::Fp::B;
  const GENERATOR: Projective<Self> = Projective::from_affine(P::G1_GENERATOR[0], P::G1_GENERATOR[1]);

  /// Whether `x0^4 * point` is `(BETA * x, -y)`.
  fn is_torsion_free(point: &Projective<Self>) -> bool {
    let product = (0..4).fold(*point, |product, _| product.mul_vartime(P::SEED));
    let image = Projective {
      x: point.x * P::Fp::BETA,
      y: -point.y,
      z: point.z,
    };
    product == image
  }
}

/// The twist of `P`. Its point `(x, y)` is `(x * w^2, y * w^3)` on the curve
/// over `Fp24` for a D-type twist, and `(x / w^2, y / w^3)` for an M-type.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct G2Curve<P>(PhantomData<P>);

impl<P: Bls24Params> G2Curve<P> {
  /// The indices in `frobenius_w_powers` of the factors of `x`, `y` and `z`
  /// under psi. Those of an M-type twist are the quotients by the powers 2
  /// and 3, scaled by the power 3.
  const PSI: [usize; 3] = match P::TWIST {
    Twist::D => [2, 3, 0],
    Twist::M => [1, 0, 3],
  };

  /// Returns the image of a point under the map that is the power to `p` on
  /// the curve over `Fp24`.
  pub(crate) fn psi(point: &Projective<Self>) -> Projective<Self> {
    let (powers, [for_x, for_y, for_z]) = (frobenius_w_powers::<P>(), Self::PSI);
    Projective {
      x: point.x.frobenius() * powers[for_x],
      y: point.y.frobenius() * powers[for_y],
      z: point.z.frobenius() * powers[for_z],
    }
  }
}

impl<P: Bls24Params> CurveSpec for G2Curve<P> {
  type Base = Fp4<P>;
  type Scalar = P::Fr;
  type Repr = P::G2Repr;

  const B: Fp4<P> = Fp4::from_coefficients(P::Fp::TWIST_B);
  const GENERATOR: Projective<Self> = Projective::from_affine(
    Fp4::from_coefficients(P::G2_GENERATOR[0]),
    Fp4::from_coefficients(P::G2_GENERATOR[1]),
  );

  /// Whether `psi(point)` is `x0 * point`.
  fn is_torsion_free(point: &Projective<Self>) -> bool {
    Self::psi(point) == point.mul_vartime(P::SEED)
  }
}

/// A point of the group of order `r` of the curve `C`, or the point at
/// infinity.
#[derive(Clone, Copy, Default, Eq, Hash, PartialEq)]
pub struct Point<C: CurveSpec>(pub(crate) Projective<C>);

/// A point of G1, the group of order `r` over the base field.
pub type G1<P> = Point<G1Curve<P>>;

/// A point of G2, the group of order `r` over `Fp4`.
pub type G2<P> = Point<G2Curve<P>>;

impl<C: CurveSpec> Point<C> {
  /// Reads a compressed point of the group or the point at infinity.
  ///
  /// # Errors
  ///
  /// Returns `InvalidMetadata`, `NotCompressed` or `InfinityNotZero` for
  /// bad metadata bits and `CoordinateNotBelowModulus` for a coefficient
  /// that reaches `p`.
  ///
  /// Returns `NotOnCurve` for the abscissa of no point and `NotInSubgroup`
  /// for a point outside the group.
  pub fn decode(bytes: &C::Repr) -> Result<Self, Error> {
    encoding::decode::<C>(bytes.as_ref()).map(Self)
  }

  /// The point at infinity.
  pub fn infinity() -> Self {
    Self(Projective::IDENTITY)
  }

  /// The generator of the group.
  pub fn base_point() -> Self {
    Self(C::GENERATOR)
  }

  /// Whether this is the point at infinity.
  pub fn is_infinity(&self) -> bool {
    self.0.is_identity().into()
  }

  /// Returns the point times a scalar, in constant time.
  pub fn times(&self, scalar: &C::Scalar) -> Self {
    Self(self.0.mul_ct(scalar))
  }

  /// Writes the point, compressed.
  pub fn encode(&self) -> C::Repr {
    let mut repr = C::Repr::default();
    encoding::encode(&self.0, repr.as_mut());
    repr
  }
}

impl<C: CurveSpec> Debug for Point<C> {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    write!(f, "Point({:x?})", self.encode().as_ref())
  }
}

impl<C: CurveSpec> Add for Point<C> {
  type Output = Self;

  fn add(self, rhs: Self) -> Self {
    Self(self.0.add(&rhs.0))
  }
}

impl<C: CurveSpec> Neg for Point<C> {
  type Output = Self;

  fn neg(self) -> Self {
    Self(self.0.neg())
  }
}

crate::util::impl_group_ops!([C: CurveSpec] Point<C>, Self(Projective::IDENTITY));

impl<C: CurveSpec> ConditionallySelectable for Point<C> {
  fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
    Self(Projective::conditional_select(&a.0, &b.0, choice))
  }
}

impl<C: CurveSpec> ConstantTimeEq for Point<C> {
  fn ct_eq(&self, other: &Self) -> Choice {
    self.0.ct_eq(&other.0)
  }
}

/// Implements the product of a point with a scalar, held or borrowed. The
/// scalar is named by its type, as two impls over `C::Scalar` would overlap.
macro_rules! impl_scalar_mul {
  ([$($lt:lifetime)?] $rhs:ty) => {
    impl<$($lt,)? C, P, const L: usize, const N: usize> Mul<$rhs> for Point<C>
    where
      C: CurveSpec<Scalar = Fr<P, L, N>>,
      P: Bls24Params,
    {
      type Output = Self;

      fn mul(self, rhs: $rhs) -> Self {
        self.times(::core::borrow::Borrow::borrow(&rhs))
      }
    }

    impl<$($lt,)? C, P, const L: usize, const N: usize> MulAssign<$rhs> for Point<C>
    where
      C: CurveSpec<Scalar = Fr<P, L, N>>,
      P: Bls24Params,
    {
      fn mul_assign(&mut self, rhs: $rhs) {
        *self = *self * rhs;
      }
    }
  };
}

impl_scalar_mul!([] Fr<P, L, N>);
impl_scalar_mul!(['a] &'a Fr<P, L, N>);

impl<C, P, const L: usize, const N: usize> Group for Point<C>
where
  C: CurveSpec<Scalar = Fr<P, L, N>>,
  P: Bls24Params,
{
  type Scalar = Fr<P, L, N>;

  /// A point other than the point at infinity, so a zero scalar is drawn
  /// again.
  fn try_random<R: TryRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
    loop {
      let scalar = Zeroizing::new(Fr::try_random(rng)?);
      if !bool::from(scalar.is_zero()) {
        return Ok(Self::base_point().times(&scalar));
      }
    }
  }

  fn identity() -> Self {
    Self::infinity()
  }

  fn generator() -> Self {
    Self::base_point()
  }

  fn is_identity(&self) -> Choice {
    self.0.is_identity()
  }

  fn double(&self) -> Self {
    Self(self.0.double())
  }
}

impl<C: CurveSpec> GroupEncoding for Point<C> {
  type Repr = C::Repr;

  fn from_bytes(bytes: &Self::Repr) -> CtOption<Self> {
    let point = Self::decode(bytes);
    CtOption::new(point.unwrap_or_default(), u8::from(point.is_ok()).into())
  }

  fn from_bytes_unchecked(bytes: &Self::Repr) -> CtOption<Self> {
    Self::from_bytes(bytes)
  }

  fn to_bytes(&self) -> Self::Repr {
    self.encode()
  }
}

impl<C, P, const L: usize, const N: usize> PrimeGroup for Point<C>
where
  C: CurveSpec<Scalar = Fr<P, L, N>>,
  P: Bls24Params,
{
}

#[cfg(all(test, feature = "p509"))]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::h2c::map_to_curve;
  use crate::tests::{modulus_be, order_be, per_curve, sample_fp, sample_twist_points, Fnv};

  use dash_dev::rng::{SeededRng, ZeroOnce};
  use group::{Group, GroupEncoding};

  /// The generators have order `r`, and the subgroup checks decide `[r]P = O`
  /// as section 5.4.1 of draft-irtf-cfrg-pairing-friendly-curves-16 defines
  /// them.
  fn assert_subgroup_checks<P: Bls24Params>() {
    let r = order_be::<P>();
    let g1 = G1Curve::<P>::GENERATOR;
    assert!(bool::from(g1.is_on_curve()) && bool::from(g1.mul_vartime_be(&r).is_identity()));
    assert!(G1Curve::<P>::is_torsion_free(&g1));
    let g2 = G2Curve::<P>::GENERATOR;
    assert!(bool::from(g2.is_on_curve()) && bool::from(g2.mul_vartime_be(&r).is_identity()));
    assert!(G2Curve::<P>::is_torsion_free(&g2));
    assert!(G1Curve::<P>::is_torsion_free(&Projective::IDENTITY));
    assert!(G2Curve::<P>::is_torsion_free(&Projective::IDENTITY));

    for u in sample_fp::<P>(6) {
      let point = map_to_curve::<P>(u);
      assert!(bool::from(point.is_on_curve()));
      let in_group = bool::from(point.mul_vartime_be(&r).is_identity());
      assert_eq!(G1Curve::<P>::is_torsion_free(&point), in_group);
      assert!(!in_group);
      let cleared = G1Curve::<P>::clear_cofactor(&point);
      assert!(bool::from(cleared.mul_vartime_be(&r).is_identity()));
      assert!(G1Curve::<P>::is_torsion_free(&cleared));
    }
    for point in sample_twist_points::<P>(3) {
      assert!(bool::from(point.is_on_curve()));
      assert!(!bool::from(point.mul_vartime_be(&r).is_identity()));
      assert!(!G2Curve::<P>::is_torsion_free(&point));
    }
  }

  per_curve!(subgroup_checks, assert_subgroup_checks);

  /// The twist's Frobenius map satisfies `m^2 - (x0 + 1) * m + p = 0`, and
  /// is `x0` on G2.
  fn assert_psi<P: Bls24Params>() {
    let p = modulus_be::<P>();
    for point in sample_twist_points::<P>(2) {
      let psi = G2Curve::<P>::psi(&point);
      assert!(bool::from(psi.is_on_curve()));
      let psi2 = G2Curve::<P>::psi(&psi);
      let trace = psi.mul_vartime(P::SEED).add(&psi);
      let sum = psi2.add(&trace.neg()).add(&point.mul_vartime_be(&p));
      assert!(bool::from(sum.is_identity()));
    }
    let g2 = G2Curve::<P>::GENERATOR;
    assert_eq!(G2Curve::<P>::psi(&g2), g2.mul_vartime(P::SEED));
  }

  per_curve!(psi, assert_psi);

  /// The `group` traits of G1 and G2 sample, assign, encode and hash points,
  /// and `Debug` writes a point by its encoding.
  fn assert_group_traits<P: Bls24Params>()
  where
    G1<P>: Group<Scalar = P::Fr> + GroupEncoding,
    G2<P>: Group<Scalar = P::Fr> + GroupEncoding,
  {
    fn check<G>(three: G::Scalar)
    where
      G: Group + GroupEncoding + core::hash::Hash + ConstantTimeEq + ConditionallySelectable,
    {
      let g = G::generator();
      let mut rng = SeededRng(7);
      let random = G::try_random(&mut rng).unwrap();
      assert_ne!(random, G::identity());
      assert_ne!(random, G::try_random(&mut rng).unwrap());
      let mut sum = g;
      sum += &g;
      sum -= g;
      sum *= three;
      sum *= &three;
      assert_eq!(sum, g * three * three);
      assert_eq!(g.double(), g + g);
      assert_eq!(G::conditional_select(&g, &random, Choice::from(1)), random);
      assert!(bool::from(G::identity().is_identity()) && !bool::from(g.is_identity()));
      assert!(bool::from(g.ct_eq(&(g + G::identity()))) && !bool::from(g.ct_eq(&random)));
      assert_eq!(G::from_bytes(&random.to_bytes()).unwrap(), random);
      assert_eq!(G::from_bytes_unchecked(&random.to_bytes()).unwrap(), random);
      assert!(bool::from(G::from_bytes(&G::Repr::default()).is_none()));
      let hash = |point: &G| {
        let mut hasher = Fnv(0xcbf2_9ce4_8422_2325);
        point.hash(&mut hasher);
        core::hash::Hasher::finish(&hasher)
      };
      assert_eq!(hash(&(g + g + g)), hash(&(g * three)));
      assert_ne!(hash(&g), hash(&random));
      let debug = |point: &G| alloc::format!("{point:?}");
      assert_eq!(debug(&(g + g + g)), debug(&(g * three)));
      assert_ne!(debug(&g), debug(&random));
    }
    check::<G1<P>>(P::Fr::from(3));
    check::<G2<P>>(P::Fr::from(3));
  }

  per_curve!(group_traits, assert_group_traits);

  /// A random point draws its scalar again after a zero.
  fn assert_random_skips_zero<P: Bls24Params>()
  where
    G1<P>: Group,
    G2<P>: Group,
  {
    assert!(!bool::from(
      G1::<P>::random(&mut ZeroOnce::new(SeededRng(5))).is_identity()
    ));
    assert!(!bool::from(
      G2::<P>::random(&mut ZeroOnce::new(SeededRng(5))).is_identity()
    ));
  }

  per_curve!(random_skips_zero, assert_random_skips_zero);

  /// vsss-rs takes the scalar field and G2 as they are. A Feldman split of a
  /// secret verifies and recombines.
  fn assert_vsss_feldman<P: Bls24Params>()
  where
    G2<P>: Group<Scalar = P::Fr> + GroupEncoding + Default,
  {
    use vsss_rs::{
      feldman, DefaultShare, FeldmanVerifierSet, IdentifierPrimeField, ReadableShareSet, ShareVerifierGroup,
    };

    type Share<F> = DefaultShare<IdentifierPrimeField<F>, IdentifierPrimeField<F>>;
    let mut rng = SeededRng(24);
    let secret = IdentifierPrimeField(P::Fr::from(0x0bad_cafe));
    let (shares, verifiers) =
      feldman::split_secret::<Share<P::Fr>, ShareVerifierGroup<G2<P>>>(3, 5, &secret, None, &mut rng).unwrap();
    for share in &shares {
      assert!(verifiers.verify_share(share).is_ok());
    }
    assert_eq!(shares[1..4].to_vec().combine().unwrap(), secret);
    let commitments = FeldmanVerifierSet::<Share<P::Fr>, ShareVerifierGroup<G2<P>>>::verifiers(&verifiers);
    assert_eq!(*commitments[0], G2::<P>::generator() * secret.0);
  }

  per_curve!(vsss_feldman, assert_vsss_feldman);
}
