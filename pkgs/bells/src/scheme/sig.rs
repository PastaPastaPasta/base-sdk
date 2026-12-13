//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Signatures of the BLS signature scheme, their aggregates and recovery.

use super::keys::PublicKey;
use crate::error::Error;
use crate::group::{G1, G2};
use crate::h2c::hash_to_g1;
use crate::pairing::pairing_product_is_one;
use crate::params::Bls24Params;
use crate::prelude::*;
use crate::util::threshold;

use group::Group;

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

  /// Recovers the signature of the constant coefficient from signature shares
  /// at their ids, by interpolation at zero. Fewer shares than the threshold
  /// give some other point, so verify the result.
  ///
  /// # Errors
  ///
  /// Returns `InsufficientShares` for fewer than two shares, `PointAtInfinity`
  /// for a share or a result at infinity, `ZeroShareId` for the id zero and
  /// `DuplicateShareId` for two shares of one id.
  pub fn recover(shares: &[(P::Fr, Self)]) -> Result<Self, Error>
  where
    G1<P>: Group<Scalar = P::Fr>,
  {
    if shares.len() < 2 {
      return Err(Error::InsufficientShares);
    }
    if shares.iter().any(|(_, sig)| sig.0.is_infinity()) {
      return Err(Error::PointAtInfinity);
    }
    let ids: Vec<P::Fr> = shares.iter().map(|(id, _)| *id).collect();
    let points: Vec<G1<P>> = shares.iter().map(|(_, sig)| sig.0).collect();
    let recovered = threshold::interpolate(&ids, &points)?;
    if recovered.is_infinity() {
      return Err(Error::PointAtInfinity);
    }
    Ok(Self(recovered))
  }
}

impl<P: Bls24Params> From<G1<P>> for Signature<P> {
  fn from(point: G1<P>) -> Self {
    Self(point)
  }
}

impl<P: Bls24Params> PublicKey<P> {
  /// The public key share of `id` from a verification vector, lowest
  /// coefficient first.
  ///
  /// # Errors
  ///
  /// Returns `InsufficientShares` for fewer than two coefficients,
  /// `PointAtInfinity` for a coefficient or share at infinity and
  /// `ZeroShareId` for the id zero.
  pub fn derive_share(master_pks: &[&Self], id: &P::Fr) -> Result<Self, Error>
  where
    G2<P>: Group<Scalar = P::Fr>,
  {
    if master_pks.len() < 2 {
      return Err(Error::InsufficientShares);
    }
    if master_pks.iter().any(|pk| pk.0.is_infinity()) {
      return Err(Error::PointAtInfinity);
    }
    threshold::check_ids(core::slice::from_ref(id))?;
    let coefficients: Vec<G2<P>> = master_pks.iter().map(|pk| pk.0).collect();
    let share = threshold::eval_poly(&coefficients, id);
    if share.is_infinity() {
      return Err(Error::PointAtInfinity);
    }
    Ok(Self(share))
  }
}

#[cfg(all(test, feature = "p509"))]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::scheme::SecretKey;
  use crate::tests::{key, per_curve};

  use dash_dev::rng::SeededRng;
  use ff::Field;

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

  /// Shares of a secret key polynomial sign, and their signatures recover that
  /// of the constant coefficient from any `threshold` of them.
  fn assert_threshold_shares<P: Bls24Params>()
  where
    G1<P>: Group<Scalar = P::Fr>,
    G2<P>: Group<Scalar = P::Fr>,
  {
    let master: Vec<SecretKey<P>> = (1..=3).map(key::<P>).collect();
    let vvec: Vec<PublicKey<P>> = master.iter().map(SecretKey::public_key).collect();
    let vvec: Vec<&PublicKey<P>> = vvec.iter().collect();
    let message: &[u8] = b"threshold";
    let expected = master[0].sign(message);
    let mut rng = SeededRng(8);
    let shares: Vec<(P::Fr, Signature<P>)> = (0..5)
      .map(|_| {
        let id = P::Fr::random(&mut rng);
        let share = SecretKey::<P>(master[0].0 + master[1].0 * id + master[2].0 * id.square());
        assert_eq!(PublicKey::derive_share(&vvec, &id), Ok(share.public_key()));
        (id, share.sign(message))
      })
      .collect();
    assert_eq!(Signature::recover(&shares[..3]), Ok(expected));
    assert_eq!(Signature::recover(&[shares[4], shares[0], shares[2]]), Ok(expected));
    assert_eq!(Signature::recover(&shares), Ok(expected));
    let short = Signature::recover(&shares[..2]).unwrap();
    assert_eq!(vvec[0].verify(message, &short), Err(Error::VerifyFailed));

    let (id, sig) = shares[0];
    let refusals = [
      (vec![], Error::InsufficientShares),
      (vec![(id, sig)], Error::InsufficientShares),
      (vec![(P::Fr::ZERO, sig), shares[1]], Error::ZeroShareId),
      (vec![(id, sig), (id, shares[1].1)], Error::DuplicateShareId),
      (vec![shares[0], shares[1], shares[0]], Error::DuplicateShareId),
      (vec![shares[0], shares[1], (P::Fr::ZERO, sig)], Error::ZeroShareId),
      (vec![(id, Signature(G1::infinity())), shares[1]], Error::PointAtInfinity),
      (
        vec![(P::Fr::ONE, sig), (P::Fr::from(2), Signature(sig.0 + sig.0))],
        Error::PointAtInfinity,
      ),
    ];
    for (shares, error) in refusals {
      assert_eq!(Signature::recover(&shares), Err(error), "{shares:?}");
    }
    assert_eq!(PublicKey::derive_share(&vvec[..1], &id), Err(Error::InsufficientShares));
    assert_eq!(PublicKey::derive_share(&vvec, &P::Fr::ZERO), Err(Error::ZeroShareId));
    let infinity = PublicKey(G2::infinity());
    assert_eq!(
      PublicKey::derive_share(&[vvec[0], &infinity], &id),
      Err(Error::PointAtInfinity)
    );
    let negated = PublicKey(-vvec[0].0);
    assert_eq!(
      PublicKey::derive_share(&[vvec[0], &negated], &P::Fr::ONE),
      Err(Error::PointAtInfinity)
    );
  }

  per_curve!(threshold_shares, assert_threshold_shares);
}
