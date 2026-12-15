//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Recovery of signatures from shares.

use crate::common::signature;

use bells::scheme::Signature;
use bells::util::threshold;
use bells::{Bls24Params, Error, G1};
use ff::Field;
use group::Group;

/// An input lists at most `SHARES` shares, each in two bytes.
const SHARES: usize = 8;

/// Recovery from shares at any ids agrees with the interpolation of their
/// scalars, and refuses too few shares, shares at infinity, and repeated or
/// zero ids.
pub fn recover<P: Bls24Params>(data: &[u8])
where
  G1<P>: Group<Scalar = P::Fr>,
{
  let (ids, multiples): (Vec<P::Fr>, Vec<P::Fr>) = data
    .chunks_exact(2)
    .take(SHARES)
    .map(|chunk| (P::Fr::from(u64::from(chunk[0])), P::Fr::from(u64::from(chunk[1]))))
    .unzip();
  let shares: Vec<(P::Fr, Signature<P>)> = ids
    .iter()
    .zip(&multiples)
    .map(|(id, multiple)| (*id, signature::<P>(&(G1::<P>::generator() * multiple))))
    .collect();
  let expected = if shares.len() < 2 {
    Err(Error::InsufficientShares)
  } else if multiples.iter().any(|multiple| bool::from(multiple.is_zero())) {
    Err(Error::PointAtInfinity)
  } else {
    match threshold::interpolate_scalar(&ids, &multiples) {
      Ok(secret) if bool::from(secret.is_zero()) => Err(Error::PointAtInfinity),
      Ok(secret) => Ok(G1::<P>::generator() * secret),
      Err(err) => Err(Error::from(err)),
    }
  };
  assert_eq!(Signature::recover(&shares).map(|sig| *sig.as_point()), expected);
}
