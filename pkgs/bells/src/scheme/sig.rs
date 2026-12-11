//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Signatures of the BLS signature scheme.

use crate::error::Error;
use crate::group::{G1, G2};
use crate::h2c::hash_to_g1;
use crate::pairing::pairing_product_is_one;
use crate::params::Bls24Params;
use crate::prelude::*;

/// CoreSign under `dst`.
///
/// # References
///
/// - Section 2.6, "CoreSign", draft-irtf-cfrg-bls-signature-07 <https://datatracker.ietf.org/doc/draft-irtf-cfrg-bls-signature/07/>
pub(crate) fn core_sign<P: Bls24Params>(sk: &P::Fr, message: &[u8], dst: &[u8]) -> G1<P> {
  hash_to_g1::<P>(message, dst).times(sk)
}

/// KeyValidate of a decoded key.
///
/// # Errors
///
/// Returns `PointAtInfinity` for the point at infinity.
pub(crate) fn key_validate<P: Bls24Params>(pk: &G2<P>) -> Result<(), Error> {
  if pk.is_infinity() {
    Err(Error::PointAtInfinity)
  } else {
    Ok(())
  }
}

/// CoreAggregateVerify over `pairs` of a key and a message, each message
/// hashed under `dst`. The keys of one message are summed, and the sum passes
/// KeyValidate as each key does. CoreVerify is the case of one pair.
///
/// # Errors
///
/// Returns `EmptyInput` for no pairs, `PointAtInfinity` when a key or the sum
/// of the keys of one message fails KeyValidate, and `VerifyFailed` when the
/// pairing check does not hold.
///
/// # References
///
/// - Section 2.9, "CoreAggregateVerify", draft-irtf-cfrg-bls-signature-07 <https://datatracker.ietf.org/doc/draft-irtf-cfrg-bls-signature/07/>
pub(crate) fn core_aggregate_verify<P: Bls24Params>(
  sig: &G1<P>,
  pairs: &[(&G2<P>, &[u8])],
  dst: &[u8],
) -> Result<(), Error> {
  if pairs.is_empty() {
    return Err(Error::EmptyInput);
  }
  let mut sums: Vec<(&[u8], G2<P>)> = Vec::with_capacity(pairs.len());
  for &(pk, message) in pairs {
    key_validate(pk)?;
    match sums.iter_mut().find(|(summed, _)| *summed == message) {
      Some((_, sum)) => *sum += *pk,
      None => sums.push((message, *pk)),
    }
  }
  let mut all = Vec::with_capacity(sums.len() + 1);
  all.push((*sig, -G2::base_point()));
  for (message, sum) in sums {
    key_validate(&sum)?;
    all.push((hash_to_g1::<P>(message, dst), sum));
  }
  if pairing_product_is_one(&all) {
    Ok(())
  } else {
    Err(Error::VerifyFailed)
  }
}

/// A signature, a point of G1 or the point at infinity.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Signature<P: Bls24Params>(pub(crate) G1<P>);

impl<P: Bls24Params> Signature<P> {
  /// `signature_to_point`.
  ///
  /// # Errors
  ///
  /// Returns the errors of [`G1::decode`].
  pub fn from_bytes(bytes: &P::G1Repr) -> Result<Self, Error> {
    G1::decode(bytes).map(Self)
  }

  /// Writes the compressed point.
  pub fn to_bytes(&self) -> P::G1Repr {
    self.0.encode()
  }

  /// The point of G1.
  pub fn as_point(&self) -> &G1<P> {
    &self.0
  }
}
