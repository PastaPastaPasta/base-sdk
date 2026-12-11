//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Signatures of the BLS signature scheme and their aggregates.

use super::keys::PublicKey;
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
  let mut sums = BTreeMap::<&[u8], G2<P>>::new();
  for &(pk, message) in pairs {
    key_validate(pk)?;
    sums.entry(message).and_modify(|sum| *sum += *pk).or_insert(*pk);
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

  /// Aggregate.
  ///
  /// # Errors
  ///
  /// Returns `EmptyInput` for no signatures.
  pub fn aggregate(sigs: &[&Self]) -> Result<Self, Error> {
    if sigs.is_empty() {
      return Err(Error::EmptyInput);
    }
    Ok(Self(sigs.iter().map(|sig| sig.0).sum()))
  }

  /// FastAggregateVerify. Sound only for keys whose proof of possession
  /// [`PublicKey::verify_possession`] accepted.
  ///
  /// # Errors
  ///
  /// Returns `EmptyInput` when no keys are given, `PointAtInfinity` when the
  /// sum of the keys is the point at infinity, and `VerifyFailed` when the
  /// pairing check does not hold.
  pub fn fast_aggregate_verify(&self, message: &[u8], pks: &[&PublicKey<P>]) -> Result<(), Error> {
    if pks.is_empty() {
      return Err(Error::EmptyInput);
    }
    let sum: G2<P> = pks.iter().map(|pk| *pk.as_point()).sum();
    core_aggregate_verify(&self.0, &[(&sum, message)], P::SIG_DST)
  }

  /// AggregateVerify of the proof-of-possession scheme. Sound only for keys
  /// whose proof of possession [`PublicKey::verify_possession`] accepted.
  ///
  /// # Errors
  ///
  /// Returns `CountMismatch` unless there is one message per key and
  /// `EmptyInput` when no keys are given.
  ///
  /// Returns `PointAtInfinity` when a key or the sum of the keys of one
  /// message fails KeyValidate, and `VerifyFailed` when the pairing check
  /// does not hold.
  pub fn aggregate_verify(&self, messages: &[&[u8]], pks: &[&PublicKey<P>]) -> Result<(), Error> {
    if pks.len() != messages.len() {
      return Err(Error::CountMismatch);
    }
    let pairs: Vec<(&G2<P>, &[u8])> = pks.iter().map(|pk| &pk.0).zip(messages.iter().copied()).collect();
    core_aggregate_verify(&self.0, &pairs, P::SIG_DST)
  }
}

#[cfg(all(test, feature = "p509"))]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::scheme::SecretKey;
  use crate::tests::{key, per_curve};

  /// Aggregate, FastAggregateVerify and AggregateVerify, whose keys of one
  /// message pass KeyValidate as a sum.
  fn assert_aggregates<P: Bls24Params>() {
    let sks: Vec<SecretKey<P>> = (1..=3).map(key::<P>).collect();
    let pks: Vec<PublicKey<P>> = sks.iter().map(SecretKey::public_key).collect();
    let refs: Vec<&PublicKey<P>> = pks.iter().collect();
    let infinity = PublicKey::<P>(G2::infinity());
    let negated = PublicKey::<P>(-pks[0].0);
    let aggregate = |messages: &[&[u8]], sks: &[SecretKey<P>]| {
      let sigs: Vec<Signature<P>> = sks.iter().zip(messages).map(|(sk, m)| sk.sign(m)).collect();
      Signature::aggregate(&sigs.iter().collect::<Vec<_>>()).unwrap()
    };
    assert_eq!(Signature::<P>::aggregate(&[]), Err(Error::EmptyInput));

    let same = aggregate(&[b"m".as_slice(); 3], &sks);
    let sum: G1<P> = sks.iter().map(|sk| *sk.sign(b"m").as_point()).sum();
    assert_eq!(*same.as_point(), sum);
    assert_eq!(same.fast_aggregate_verify(b"m", &refs), Ok(()));
    assert_eq!(
      same.fast_aggregate_verify(b"m", &[refs[0], refs[1], refs[2], &infinity]),
      Ok(())
    );
    assert_eq!(same.fast_aggregate_verify(b"m", &refs[..2]), Err(Error::VerifyFailed));
    assert_eq!(same.fast_aggregate_verify(b"n", &refs), Err(Error::VerifyFailed));
    assert_eq!(same.fast_aggregate_verify(b"m", &[]), Err(Error::EmptyInput));
    assert_eq!(
      Signature(G1::infinity()).fast_aggregate_verify(b"m", &[refs[0], &negated]),
      Err(Error::PointAtInfinity)
    );

    let messages: [&[u8]; 3] = [b"a", b"b", b"c"];
    let distinct = aggregate(&messages, &sks);
    assert_eq!(distinct.aggregate_verify(&messages, &refs), Ok(()));
    assert_eq!(
      distinct.aggregate_verify(&[b"b", b"a", b"c"], &refs),
      Err(Error::VerifyFailed)
    );
    assert_eq!(
      distinct.aggregate_verify(&messages[..2], &refs),
      Err(Error::CountMismatch)
    );
    assert_eq!(distinct.aggregate_verify(&[], &[]), Err(Error::EmptyInput));
    let repeated: [&[u8]; 3] = [b"a", b"a", b"c"];
    assert_eq!(aggregate(&repeated, &sks).aggregate_verify(&repeated, &refs), Ok(()));

    let one = sks[0].sign(b"a");
    assert_eq!(
      one.aggregate_verify(&[b"a", b"a"], &[refs[0], &infinity]),
      Err(Error::PointAtInfinity)
    );
    assert_eq!(
      Signature(G1::infinity()).aggregate_verify(&[b"a", b"a"], &[refs[0], &negated]),
      Err(Error::PointAtInfinity)
    );
    let difference = Signature(one.0 - sks[0].sign(b"b").0);
    assert_eq!(difference.aggregate_verify(&[b"a", b"b"], &[refs[0], &negated]), Ok(()));
  }

  per_curve!(aggregates, assert_aggregates);
}
