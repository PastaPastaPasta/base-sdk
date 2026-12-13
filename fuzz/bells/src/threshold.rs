//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Dealing of threshold shares and recovery from them.

use crate::common::{public_key, refused, secret_key, signature};

use bells::scheme::{PublicKey, Signature};
use bells::util::threshold;
use bells::{Bls24Params, Error, G1, G2};
use ff::{Field, PrimeField};
use group::Group;

/// A polynomial has at most `COEFFICIENTS` coefficients, which bounds the
/// threshold.
const COEFFICIENTS: u8 = 4;

/// A dealing gives at most `EXTRA_SHARES` shares beyond the threshold.
const EXTRA_SHARES: u8 = 2;

/// Bytes of a coefficient, a big-endian number below its sign bit.
const COEFFICIENT_BYTES: usize = 4;

/// The bit of a coefficient for its negative, which lets shares be zero.
const NEGATIVE: u32 = 1 << 31;

/// The shares of a secret polynomial match its evaluation, its verification
/// vector derives their keys, and the signature shares of every threshold
/// subset recover the signature of its constant coefficient.
pub fn threshold<P: Bls24Params>(data: &[u8])
where
  G1<P>: Group<Scalar = P::Fr>,
  G2<P>: Group<Scalar = P::Fr>,
{
  let Some((&header, rest)) = data.split_first() else {
    return;
  };
  let degree = usize::from(1 + header % COEFFICIENTS);
  let count = degree + usize::from((header / COEFFICIENTS) % (EXTRA_SHARES + 1));
  let Some((coefficients, rest)) = rest.split_at_checked(degree * COEFFICIENT_BYTES) else {
    return;
  };
  let Some((ids, message)) = rest.split_at_checked(count) else {
    return;
  };
  let coefficients: Vec<P::Fr> = coefficients
    .chunks_exact(COEFFICIENT_BYTES)
    .map(coefficient::<P>)
    .collect();
  let ids: Vec<P::Fr> = ids.iter().map(|id| P::Fr::from(u64::from(*id))).collect();
  let values: Vec<P::Fr> = ids.iter().map(|id| evaluate(&coefficients, id)).collect();

  assert_eq!(threshold::eval_poly_scalar(&[], &P::Fr::ONE), P::Fr::ZERO);
  assert_eq!(threshold::eval_poly::<G2<P>>(&[], &P::Fr::ONE), G2::<P>::identity());
  assert_eq!(
    threshold::interpolate_scalar(&ids, &values[1..]).map_err(Error::from),
    Err(Error::CountMismatch)
  );
  assert_eq!(
    threshold::interpolate::<G1<P>>(&ids, &[]).map_err(Error::from),
    Err(Error::CountMismatch)
  );

  let vvec: Vec<PublicKey<P>> = coefficients
    .iter()
    .map(|c| public_key::<P>(&G2::<P>::base_point().times(c)))
    .collect();
  let vvec: Vec<&PublicKey<P>> = vvec.iter().collect();
  for (id, value) in ids.iter().zip(&values) {
    assert_eq!(
      threshold::eval_poly_scalar(&coefficients, id),
      *value,
      "share of {id:?}"
    );
    let expected = if degree < 2 {
      Err(Error::InsufficientShares)
    } else if coefficients.iter().any(|c| bool::from(c.is_zero())) {
      Err(Error::PointAtInfinity)
    } else if bool::from(id.is_zero()) {
      Err(Error::ZeroShareId)
    } else if bool::from(value.is_zero()) {
      Err(Error::PointAtInfinity)
    } else {
      match secret_key::<P>(value) {
        Some(sk) => Ok(sk.public_key()),
        None => refused(&Error::InvalidSecretKey),
      }
    };
    assert_eq!(PublicKey::derive_share(&vvec, id), expected, "key share of {id:?}");
  }

  let shares: Vec<(P::Fr, Signature<P>)> = ids
    .iter()
    .zip(&values)
    .map(|(id, value)| (*id, sign::<P>(value, message)))
    .collect();
  let master = sign::<P>(&coefficients[0], message);
  for subset in (0u32..1 << count).filter(|mask| mask.count_ones() as usize == degree) {
    let picked = |i: &usize| subset >> i & 1 == 1;
    let shares: Vec<_> = (0..count).filter(picked).map(|i| shares[i]).collect();
    let ids: Vec<P::Fr> = (0..count).filter(picked).map(|i| ids[i]).collect();
    let values: Vec<P::Fr> = (0..count).filter(picked).map(|i| values[i]).collect();
    let interpolated = threshold::interpolate_scalar(&ids, &values).map_err(Error::from);
    assert_eq!(interpolated, recovery_error(&ids, None).map(|()| coefficients[0]));
    let expected = if degree < 2 {
      Err(Error::InsufficientShares)
    } else if values.iter().any(|value| bool::from(value.is_zero())) {
      Err(Error::PointAtInfinity)
    } else {
      recovery_error(&ids, Some(&coefficients[0])).map(|()| master)
    };
    assert_eq!(Signature::recover(&shares), expected, "recovery from {ids:?}");
  }
}

/// Returns the coefficient that big-endian `bytes` hold.
fn coefficient<P: Bls24Params>(bytes: &[u8]) -> P::Fr {
  let number = bytes.iter().fold(0u32, |n, byte| n << 8 | u32::from(*byte));
  let magnitude = P::Fr::from(u64::from(number & !NEGATIVE));
  if number & NEGATIVE == 0 {
    magnitude
  } else {
    -magnitude
  }
}

/// Returns `coefficients[0] + coefficients[1] * x + ...`, summing the
/// products with the powers of `x`.
fn evaluate<F: Field>(coefficients: &[F], x: &F) -> F {
  let mut power = F::ONE;
  let mut sum = F::ZERO;
  for coefficient in coefficients {
    sum += *coefficient * power;
    power *= x;
  }
  sum
}

/// The refusal of a recovery at `ids`, by the order bells checks them in,
/// and of a recovered `secret` of zero.
///
/// # Errors
///
/// Returns `ZeroShareId` for a zero id, `DuplicateShareId` for a repeated id
/// and `PointAtInfinity` for a zero `secret`.
fn recovery_error<F: PrimeField>(ids: &[F], secret: Option<&F>) -> Result<(), Error> {
  if ids.iter().any(|id| bool::from(id.is_zero())) {
    return Err(Error::ZeroShareId);
  }
  let distinct = ids.iter().enumerate().all(|(i, id)| !ids[..i].contains(id));
  if !distinct {
    return Err(Error::DuplicateShareId);
  }
  if secret.is_some_and(|secret| bool::from(secret.is_zero())) {
    return Err(Error::PointAtInfinity);
  }
  Ok(())
}

/// Returns the signature of `message` under the secret key `scalar`, the
/// point at infinity for zero.
fn sign<P: Bls24Params>(scalar: &P::Fr, message: &[u8]) -> Signature<P> {
  match secret_key::<P>(scalar) {
    Some(sk) => sk.sign(message),
    None => signature(&G1::infinity()),
  }
}
