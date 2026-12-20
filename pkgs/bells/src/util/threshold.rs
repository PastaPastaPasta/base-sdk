//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Polynomial evaluation and Lagrange interpolation over a prime-order group.

use crate::prelude::*;

use ff::{BatchInverter, Field, PrimeField};
use group::Group;
use zeroize::{Zeroize, Zeroizing};

/// Errors of threshold shares and their ids.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum ThresholdError {
  /// share ids and shares differ in count
  #[error("share id and share counts differ")]
  CountMismatch,
  /// two share ids are one scalar
  #[error("duplicate share id")]
  DuplicateShareId,
  /// a share id is the scalar zero
  #[error("share id is zero")]
  ZeroShareId,
}

/// Checks that the ids are nonzero and pairwise distinct as scalars.
///
/// Two ids that are one scalar give a zero Lagrange denominator.
///
/// # Errors
///
/// Returns `ZeroShareId` when an id is zero, else `DuplicateShareId` when two
/// ids are one scalar.
pub fn check_ids<F: PrimeField>(ids: &[F]) -> Result<(), ThresholdError> {
  if ids.iter().any(|id| bool::from(id.is_zero())) {
    return Err(ThresholdError::ZeroShareId);
  }
  let mut reprs: Vec<F::Repr> = ids.iter().map(PrimeField::to_repr).collect();
  reprs.sort_unstable_by(|a, b| a.as_ref().cmp(b.as_ref()));
  if reprs.windows(2).any(|pair| pair[0].as_ref() == pair[1].as_ref()) {
    return Err(ThresholdError::DuplicateShareId);
  }
  Ok(())
}

/// Checks that each share has an id and that the ids pass [`check_ids`].
fn check_shares<F: PrimeField>(ids: &[F], count: usize) -> Result<(), ThresholdError> {
  if ids.len() != count {
    return Err(ThresholdError::CountMismatch);
  }
  check_ids(ids)
}

/// Returns the Lagrange coefficients at zero for ids that pass [`check_ids`].
///
/// The coefficient of `ids[i]` is the product of `ids[j] / (ids[j] - ids[i])`
/// over every other `j`.
fn lagrange_at_zero<F: Field>(ids: &[F]) -> Vec<F> {
  let (nums, mut dens): (Vec<F>, Vec<F>) = ids
    .iter()
    .enumerate()
    .map(|(i, id_i)| {
      let mut num = F::ONE;
      let mut den = F::ONE;
      for (j, id_j) in ids.iter().enumerate() {
        if i == j {
          continue;
        }
        num *= id_j;
        den *= *id_j - id_i;
      }
      (num, den)
    })
    .unzip();
  // One inversion serves every denominator. A zero denominator stays zero.
  let mut scratch = vec![F::ONE; ids.len()];
  BatchInverter::invert_with_external_scratch(&mut dens, &mut scratch);
  nums.into_iter().zip(dens).map(|(num, den)| num * den).collect()
}

/// Returns the value at zero of the polynomial through `points` at `ids`.
///
/// # Errors
///
/// Returns `CountMismatch` when `ids` and `points` differ in length, else an
/// error of [`check_ids`].
pub fn interpolate<G: Group>(ids: &[G::Scalar], points: &[G]) -> Result<G, ThresholdError> {
  check_shares(ids, points.len())?;
  let sum = lagrange_at_zero(ids)
    .into_iter()
    .zip(points)
    .fold(G::identity(), |sum, (coeff, point)| sum + *point * coeff);
  Ok(sum)
}

/// Returns the value at zero of the polynomial through `scalars` at `ids`.
///
/// The coefficients and every term are wiped, as the scalars may be secret
/// shares.
///
/// # Errors
///
/// Returns `CountMismatch` when `ids` and `scalars` differ in length, else an
/// error of [`check_ids`].
pub fn interpolate_scalar<F: PrimeField + Zeroize>(ids: &[F], scalars: &[F]) -> Result<F, ThresholdError> {
  check_shares(ids, scalars.len())?;
  let coeffs = Zeroizing::new(lagrange_at_zero(ids));
  let mut result = F::ZERO;
  for (coeff, scalar) in coeffs.iter().zip(scalars) {
    let mut term = *coeff * scalar;
    result += term;
    term.zeroize();
  }
  Ok(result)
}

/// Returns `coeffs[0] + coeffs[1] * x + coeffs[2] * x^2 + ...` by Horner's
/// method, the identity for no coefficients.
pub fn eval_poly<G: Group>(coeffs: &[G], x: &G::Scalar) -> G {
  let Some((highest, lower)) = coeffs.split_last() else {
    return G::identity();
  };
  lower.iter().rev().fold(*highest, |acc, coeff| acc * x + coeff)
}

/// Returns `coeffs[0] + coeffs[1] * x + coeffs[2] * x^2 + ...` by Horner's
/// method, zero for no coefficients.
pub fn eval_poly_scalar<F: Field>(coeffs: &[F], x: &F) -> F {
  let Some((highest, lower)) = coeffs.split_last() else {
    return F::ZERO;
  };
  lower.iter().rev().fold(*highest, |acc, coeff| acc * x + coeff)
}

#[cfg(test)]
mod tests {
  // TODO(kwvg): replace Ristretto with a BLS curve of this crate.
  use super::*;

  use curve25519_dalek::{RistrettoPoint, Scalar};
  use rstest::rstest;

  /// Coefficients of `7 + 5x + 3x^2`.
  fn coeffs() -> [Scalar; 3] {
    [Scalar::from(7u64), Scalar::from(5u64), Scalar::from(3u64)]
  }

  fn scalars(ids: &[u64]) -> Vec<Scalar> {
    ids.iter().copied().map(Scalar::from).collect()
  }

  #[rstest]
  #[case::distinct(&[1, 2, 3], Ok(()))]
  #[case::zero(&[1, 0, 3], Err(ThresholdError::ZeroShareId))]
  #[case::duplicate(&[3, 1, 3], Err(ThresholdError::DuplicateShareId))]
  #[case::zero_before_duplicate(&[0, 0], Err(ThresholdError::ZeroShareId))]
  fn check_ids_cases(#[case] ids: &[u64], #[case] expected: Result<(), ThresholdError>) {
    assert_eq!(check_ids(&scalars(ids)), expected);
  }

  #[rstest]
  #[case::three(&[1, 2, 3])]
  #[case::sparse(&[9, 4, 1000])]
  fn interpolate_recovers_constant(#[case] ids: &[u64]) {
    let ids = scalars(ids);
    let coeffs = coeffs();
    let ys: Vec<Scalar> = ids.iter().map(|x| eval_poly_scalar(&coeffs, x)).collect();
    assert_eq!(interpolate_scalar(&ids, &ys), Ok(coeffs[0]));

    let g = RistrettoPoint::generator();
    let points: Vec<RistrettoPoint> = coeffs.iter().map(|c| g * c).collect();
    let ys: Vec<RistrettoPoint> = ids.iter().map(|x| eval_poly(&points, x)).collect();
    assert_eq!(interpolate(&ids, &ys), Ok(points[0]));
  }

  #[test]
  fn interpolate_rejects_bad_shares() {
    let g = RistrettoPoint::generator();
    let ids = scalars(&[1, 2, 2]);
    assert_eq!(interpolate(&ids[..2], &[g]), Err(ThresholdError::CountMismatch));
    assert_eq!(interpolate(&ids, &[g; 3]), Err(ThresholdError::DuplicateShareId));
    assert_eq!(
      interpolate_scalar(&ids[..2], &[Scalar::ONE]),
      Err(ThresholdError::CountMismatch)
    );
    assert_eq!(
      interpolate_scalar(&ids, &[Scalar::ONE; 3]),
      Err(ThresholdError::DuplicateShareId)
    );
  }

  #[test]
  fn eval_poly_of_nothing() {
    assert_eq!(
      eval_poly::<RistrettoPoint>(&[], &Scalar::ONE),
      RistrettoPoint::identity()
    );
    assert_eq!(eval_poly_scalar(&[], &Scalar::ONE), Scalar::ZERO);
  }
}
