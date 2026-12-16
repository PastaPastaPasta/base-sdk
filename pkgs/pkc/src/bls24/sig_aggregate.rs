//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! BLS24-509 key and signature aggregation and aggregate verification.

use super::public_ops::Bls24PublicKey;
use super::secret_ops::Bls24SecretKey;
use super::sig_ops::Bls24Signature;
use super::stack::wiped;
use crate::bls::BlsError;
use crate::prelude::*;

use bells::p509::{B24509PublicKey, B24509SecretKey, B24509Signature, B24509G2};
use bells::Error as BellsError;
use zeroize::Zeroizing;

use core::ops::AddAssign;

impl Bls24SecretKey {
  /// Sum multiple secret keys (mod group order).
  ///
  /// # Errors
  ///
  /// Returns `EmptyAggregation` when no keys are given, or `InvalidSecretKey`
  /// when a key was zeroized or the sum is zero.
  pub fn aggregate(keys: &[&Self]) -> Result<Self, BlsError> {
    let (first, rest) = keys.split_first().ok_or(BlsError::EmptyAggregation)?;
    wiped(|| {
      let mut sum = Zeroizing::new(*first.live_scalar()?);
      for key in rest {
        sum.add_assign(key.live_scalar()?);
      }
      B24509SecretKey::from_scalar(&sum).map_err(|_| BlsError::InvalidSecretKey)
    })
    .map(Self)
  }
}

impl Bls24PublicKey {
  /// Aggregate multiple public keys into one.
  ///
  /// The sum admits rogue keys, so each key's proof of possession must be
  /// verified first.
  ///
  /// # Errors
  ///
  /// Returns `EmptyAggregation` when no keys are given, or `InvalidPublicKey`
  /// when the sum is the point at infinity.
  pub fn aggregate(keys: &[&Self]) -> Result<Self, BlsError> {
    if keys.is_empty() {
      return Err(BlsError::EmptyAggregation);
    }
    let sum: B24509G2 = keys.iter().map(|key| *key.0.as_point()).sum();
    if sum.is_infinity() {
      return Err(BlsError::InvalidPublicKey);
    }
    Ok(Self(B24509PublicKey::from(sum)))
  }
}

impl Bls24Signature {
  /// Aggregate multiple signatures into one.
  ///
  /// # Errors
  ///
  /// Returns `EmptyAggregation` when no signatures are given, or
  /// `InvalidSignature` when the sum is the point at infinity.
  pub fn aggregate(sigs: &[&Self]) -> Result<Self, BlsError> {
    let inner: Vec<&B24509Signature> = sigs.iter().map(|sig| &sig.0).collect();
    let sum = B24509Signature::aggregate(&inner).map_err(|_| BlsError::EmptyAggregation)?;
    if sum.as_point().is_infinity() {
      return Err(BlsError::InvalidSignature);
    }
    Ok(Self(sum))
  }

  /// Remove `other` from this signature, leaving behind the aggregate of the
  /// rest.
  ///
  /// # Errors
  ///
  /// Returns `InvalidSignature` when the difference is the point at infinity.
  pub fn sub_insecure(&self, other: &Self) -> Result<Self, BlsError> {
    let difference = *self.0.as_point() - *other.0.as_point();
    if difference.is_infinity() {
      return Err(BlsError::InvalidSignature);
    }
    Ok(Self(B24509Signature::from(difference)))
  }

  /// Verify an aggregate carrying one 32-byte hashed message per signer.
  ///
  /// Each key's proof of possession must be verified first, as for
  /// [`Self::verify_aggregates_messages`].
  ///
  /// # Errors
  ///
  /// Returns `CountMismatch` when the digest and key counts differ,
  /// `EmptyAggregation` when no keys are given, or `VerifyFailed` on
  /// mismatch.
  pub fn verify_aggregates_digests(&self, digests: &[[u8; 32]], pks: &[&Bls24PublicKey]) -> Result<(), BlsError> {
    let msgs: Vec<&[u8]> = digests.iter().map(<[u8; 32]>::as_slice).collect();
    self.verify_aggregates_messages(&msgs, pks)
  }

  /// Verify an aggregate carrying one arbitrary-length message per signer.
  ///
  /// Messages may repeat, so each key's proof of possession must be verified
  /// first.
  ///
  /// # Errors
  ///
  /// Returns `CountMismatch` when the message and key counts differ,
  /// `EmptyAggregation` when no keys are given, or `VerifyFailed` on
  /// mismatch.
  pub fn verify_aggregates_messages(&self, msgs: &[&[u8]], pks: &[&Bls24PublicKey]) -> Result<(), BlsError> {
    let inner: Vec<&B24509PublicKey> = pks.iter().map(|pk| &pk.0).collect();
    self.0.aggregate_verify(msgs, &inner).map_err(aggregate_error)
  }

  /// Verify an aggregated signature where every signer signed the same
  /// 32-byte hashed message.
  ///
  /// Binds only the sum of `pks`, so each key's proof of possession must be
  /// verified first.
  ///
  /// # Errors
  ///
  /// Returns `EmptyAggregation` when no keys are given, or `VerifyFailed` on
  /// mismatch.
  pub fn fast_verify_aggregates_digest(&self, digest: &[u8; 32], pks: &[&Bls24PublicKey]) -> Result<(), BlsError> {
    self.fast_verify_aggregates_message(digest, pks)
  }

  /// Verify an aggregated signature where every signer signed one
  /// arbitrary-length message.
  ///
  /// Each key's proof of possession must be verified first, as for
  /// [`Self::fast_verify_aggregates_digest`].
  ///
  /// # Errors
  ///
  /// Returns `EmptyAggregation` when no keys are given, or `VerifyFailed` on
  /// mismatch.
  pub fn fast_verify_aggregates_message(&self, msg: &[u8], pks: &[&Bls24PublicKey]) -> Result<(), BlsError> {
    let inner: Vec<&B24509PublicKey> = pks.iter().map(|pk| &pk.0).collect();
    self.0.fast_aggregate_verify(msg, &inner).map_err(aggregate_error)
  }
}

/// The error of an aggregate verification.
fn aggregate_error(err: BellsError) -> BlsError {
  match err {
    BellsError::CountMismatch => BlsError::CountMismatch,
    BellsError::EmptyInput => BlsError::EmptyAggregation,
    _ => BlsError::VerifyFailed,
  }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::tests::bls24::SEEDS;

  use dash_dev::{arr_from_hex, vec_from_hex, Corpus};
  use rstest::rstest;
  use serde::Deserialize;
  use zeroize::Zeroize;

  fn keys() -> Vec<Bls24SecretKey> {
    SEEDS
      .iter()
      .map(|seed| Bls24SecretKey::from_ikm(seed).unwrap())
      .collect()
  }

  /// Sums commute with signing, and subtraction undoes a sum.
  #[rstest]
  fn aggregates_agree_with_signing() {
    let sks = keys();
    let pks: Vec<_> = sks.iter().map(Bls24SecretKey::public_key).collect();
    let sigs: Vec<_> = sks.iter().map(|sk| sk.sign_message(b"msg")).collect();
    let sum_sk = Bls24SecretKey::aggregate(&sks.iter().collect::<Vec<_>>()).unwrap();
    let sum_sig = Bls24Signature::aggregate(&sigs.iter().collect::<Vec<_>>()).unwrap();
    assert_eq!(
      Bls24PublicKey::aggregate(&pks.iter().collect::<Vec<_>>()),
      Ok(sum_sk.public_key())
    );
    assert_eq!(sum_sig, sum_sk.sign_message(b"msg"));
    assert_eq!(
      sum_sig.sub_insecure(&sigs[2]),
      Bls24Signature::aggregate(&[&sigs[0], &sigs[1]])
    );
  }

  /// No input names no sum, and a sum to zero names no key or signature.
  #[rstest]
  fn degenerate_sums_refused() {
    let sk = Bls24SecretKey::from_ikm(&SEEDS[0]).unwrap();
    let neg = sk.negate().unwrap();
    let sig = sk.sign_message(b"msg");
    let neg_sig = neg.sign_message(b"msg");
    assert_eq!(Bls24SecretKey::aggregate(&[]).err(), Some(BlsError::EmptyAggregation));
    assert_eq!(Bls24PublicKey::aggregate(&[]), Err(BlsError::EmptyAggregation));
    assert_eq!(Bls24Signature::aggregate(&[]), Err(BlsError::EmptyAggregation));
    assert_eq!(
      Bls24SecretKey::aggregate(&[&sk, &neg]).err(),
      Some(BlsError::InvalidSecretKey)
    );
    assert_eq!(
      Bls24PublicKey::aggregate(&[&sk.public_key(), &neg.public_key()]),
      Err(BlsError::InvalidPublicKey)
    );
    assert_eq!(
      Bls24Signature::aggregate(&[&sig, &neg_sig]),
      Err(BlsError::InvalidSignature)
    );
    assert_eq!(sig.sub_insecure(&sig), Err(BlsError::InvalidSignature));
  }

  /// A zeroized key adds nothing, so a sum with one would hand out the rest.
  #[rstest]
  fn aggregate_refuses_a_zeroized_key() {
    let [live, other, _] = SEEDS.map(|seed| Bls24SecretKey::from_ikm(&seed).unwrap());
    let mut zeroized = other.clone();
    zeroized.zeroize();
    assert!(Bls24SecretKey::aggregate(&[&live, &other]).is_ok());
    for keys in [[&live, &zeroized], [&zeroized, &live]] {
      assert_eq!(Bls24SecretKey::aggregate(&keys).err(), Some(BlsError::InvalidSecretKey));
    }
  }

  /// Each message must pair with its own key, and messages may repeat.
  #[rstest]
  fn verify_aggregates_pairs_messages_with_keys() {
    let sks = keys();
    let pks: Vec<_> = sks.iter().map(Bls24SecretKey::public_key).collect();
    let pk_refs: Vec<_> = pks.iter().collect();
    let digests = [[1; 32], [2; 32], [3; 32]];
    let msgs: Vec<&[u8]> = digests.iter().map(<[u8; 32]>::as_slice).collect();
    let sigs: Vec<_> = sks.iter().zip(&digests).map(|(sk, d)| sk.sign_digest(d)).collect();
    let sum = Bls24Signature::aggregate(&sigs.iter().collect::<Vec<_>>()).unwrap();
    assert_eq!(sum.verify_aggregates_digests(&digests, &pk_refs), Ok(()));
    assert_eq!(sum.verify_aggregates_messages(&msgs, &pk_refs), Ok(()));
    assert_eq!(
      sum.verify_aggregates_digests(&[digests[1], digests[0], digests[2]], &pk_refs),
      Err(BlsError::VerifyFailed)
    );
    assert_eq!(
      sum.verify_aggregates_digests(&digests[..2], &pk_refs),
      Err(BlsError::CountMismatch)
    );
    assert_eq!(sum.verify_aggregates_digests(&[], &[]), Err(BlsError::EmptyAggregation));

    let same: Vec<_> = sks.iter().map(|sk| sk.sign_digest(&digests[0])).collect();
    let same_sum = Bls24Signature::aggregate(&same.iter().collect::<Vec<_>>()).unwrap();
    assert_eq!(same_sum.verify_aggregates_digests(&[digests[0]; 3], &pk_refs), Ok(()));
  }

  #[rstest]
  fn fast_verify_aggregates_needs_every_key() {
    let sks = keys();
    let pks: Vec<_> = sks.iter().map(Bls24SecretKey::public_key).collect();
    let pk_refs: Vec<_> = pks.iter().collect();
    let digest = [9; 32];
    let sigs: Vec<_> = sks.iter().map(|sk| sk.sign_digest(&digest)).collect();
    let sum = Bls24Signature::aggregate(&sigs.iter().collect::<Vec<_>>()).unwrap();
    assert_eq!(sum.fast_verify_aggregates_digest(&digest, &pk_refs), Ok(()));
    assert_eq!(sum.fast_verify_aggregates_message(&digest, &pk_refs), Ok(()));
    assert_eq!(
      sum.fast_verify_aggregates_digest(&digest, &pk_refs[..2]),
      Err(BlsError::VerifyFailed)
    );
    assert_eq!(
      sum.fast_verify_aggregates_digest(&digest, &[]),
      Err(BlsError::EmptyAggregation)
    );
  }

  #[derive(Deserialize)]
  struct AggregateVector {
    pks: Vec<String>,
    msgs: Vec<String>,
    sig: String,
    out: Verified,
  }

  /// SageMath's verdict on an aggregate signature, by its pairing product.
  #[derive(Clone, Copy, Deserialize)]
  #[serde(rename_all = "snake_case")]
  enum Verified {
    Valid,
    Invalid,
  }

  /// AggregateVerify, and FastAggregateVerify where one message is signed,
  /// against SageMath.
  #[rstest]
  fn aggregate_verification_matches_vectors() {
    let vectors: Vec<AggregateVector> =
      Corpus::open(env!("CARGO_MANIFEST_DIR"), "bls24_aggregate").vectors("aggregate");
    for (case, v) in vectors.into_iter().enumerate() {
      let pks: Vec<Bls24PublicKey> = v
        .pks
        .iter()
        .map(|pk| Bls24PublicKey::from_bytes(&arr_from_hex(pk)).unwrap())
        .collect();
      let pks: Vec<&Bls24PublicKey> = pks.iter().collect();
      let msgs: Vec<Vec<u8>> = v.msgs.iter().map(|msg| vec_from_hex(msg)).collect();
      let msgs: Vec<&[u8]> = msgs.iter().map(Vec::as_slice).collect();
      let sig = Bls24Signature::from_bytes(&arr_from_hex(&v.sig)).unwrap();
      let expected = match v.out {
        Verified::Valid => Ok(()),
        Verified::Invalid => Err(BlsError::VerifyFailed),
      };
      assert_eq!(sig.verify_aggregates_messages(&msgs, &pks), expected, "{case}");
      if msgs.iter().all(|msg| *msg == msgs[0]) {
        assert_eq!(sig.fast_verify_aggregates_message(msgs[0], &pks), expected, "{case}");
      }
    }
  }
}
