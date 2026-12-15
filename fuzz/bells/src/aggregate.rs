//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Verification of aggregates over signers of known scalars.

use crate::common::{public_key, secret_key, signature, FLAG_ALTER, FLAG_SHORT, SIGNER_NEGATE, SIGNER_SIGNS};

use bells::scheme::{PublicKey, Signature};
use bells::{Bls24Params, Error, G1, G2};
use ff::Field;

/// An input lists at most `SIGNERS` signers, each in three bytes.
const SIGNERS: usize = 4;

/// Bytes of a signer, two of its scalar and one of flags.
const SIGNER_BYTES: usize = 3;

/// Messages the signers pick from, few so that they repeat.
const MESSAGES: u8 = 3;

/// A signer of a small scalar, zero for the key at infinity.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Signer<P: Bls24Params> {
  scalar: P::Fr,
  pk: PublicKey<P>,
  message: Vec<u8>,
  /// The scalar times the hash of the message.
  sig: Signature<P>,
  signs: bool,
}

impl<P: Bls24Params> Signer<P> {
  /// Reads a signer from its bytes, signing `base` with the index of its
  /// message appended.
  fn new(&[high, low, flags]: &[u8; SIGNER_BYTES], base: &[u8]) -> Self {
    let magnitude = P::Fr::from(u64::from(u16::from_be_bytes([high, low])));
    let scalar = if flags & SIGNER_NEGATE == 0 {
      magnitude
    } else {
      -magnitude
    };
    let mut message = base.to_vec();
    message.push((flags >> 1) % MESSAGES);
    let (pk, sig) = match secret_key::<P>(&scalar) {
      Some(sk) => (sk.public_key(), sk.sign(&message)),
      None => (public_key(&G2::infinity()), signature(&G1::infinity())),
    };
    Self {
      scalar,
      pk,
      message,
      sig,
      signs: flags & SIGNER_SIGNS != 0,
    }
  }
}

/// Aggregates verify exactly when they are the sum the scalars of the signers
/// `data` lists give, and refuse keys at infinity, alone or summed per message.
pub fn aggregate<P: Bls24Params>(data: &[u8]) {
  let Some((&header, rest)) = data.split_first() else {
    return;
  };
  let count = (usize::from(header) % (SIGNERS + 1)).min(rest.len() / SIGNER_BYTES);
  let (bytes, base) = rest.split_at(count * SIGNER_BYTES);
  let signers: Vec<Signer<P>> = bytes
    .chunks_exact(SIGNER_BYTES)
    .filter_map(|chunk| chunk.try_into().ok())
    .map(|chunk| Signer::new(chunk, base))
    .collect();

  let parts: Vec<&Signature<P>> = signers
    .iter()
    .filter(|signer| signer.signs)
    .map(|signer| &signer.sig)
    .collect();
  let aggregate = Signature::aggregate(&parts);
  let sum = parts.iter().fold(G1::<P>::infinity(), |sum, sig| sum + *sig.as_point());
  if parts.is_empty() {
    assert_eq!(aggregate, Err(Error::EmptyInput));
  } else {
    assert_eq!(aggregate.map(|sig| *sig.as_point()), Ok(sum));
  }
  let point = if header & FLAG_ALTER == 0 {
    sum
  } else {
    sum + G1::base_point()
  };
  let sig = signature(&point);

  let pks: Vec<&PublicKey<P>> = signers.iter().map(|signer| &signer.pk).collect();
  let mut messages: Vec<&[u8]> = signers.iter().map(|signer| signer.message.as_slice()).collect();
  if header & FLAG_SHORT != 0 {
    messages.pop();
  }
  let all = signers
    .iter()
    .fold(G1::<P>::infinity(), |sum, signer| sum + *signer.sig.as_point());
  let expected = if messages.len() != pks.len() {
    Err(Error::CountMismatch)
  } else if signers.is_empty() {
    Err(Error::EmptyInput)
  } else if signers.iter().any(|signer| bool::from(signer.scalar.is_zero())) || any_sum_zero(&signers) {
    Err(Error::PointAtInfinity)
  } else {
    holds(&point, &all)
  };
  assert_eq!(sig.aggregate_verify(&messages, &pks), expected, "AggregateVerify");

  let Some(first) = signers.first() else {
    assert_eq!(sig.fast_aggregate_verify(base, &pks), Err(Error::EmptyInput));
    return;
  };
  let total: P::Fr = signers.iter().map(|signer| signer.scalar).sum();
  let expected = match secret_key::<P>(&total) {
    Some(sk) => holds(&point, sk.sign(&first.message).as_point()),
    None => Err(Error::PointAtInfinity),
  };
  assert_eq!(
    sig.fast_aggregate_verify(&first.message, &pks),
    expected,
    "FastAggregateVerify"
  );

  let expected = if bool::from(first.scalar.is_zero()) {
    Err(Error::PointAtInfinity)
  } else {
    holds(&point, first.sig.as_point())
  };
  assert_eq!(first.pk.verify(&first.message, &sig), expected, "Verify");
}

/// Whether the scalars of the signers of some message sum to zero.
fn any_sum_zero<P: Bls24Params>(signers: &[Signer<P>]) -> bool {
  signers.iter().any(|signer| {
    let sum: P::Fr = signers
      .iter()
      .filter(|other| other.message == signer.message)
      .map(|other| other.scalar)
      .sum();
    bool::from(sum.is_zero())
  })
}

/// The outcome of a pairing check of `point` against the signature it needs.
///
/// # Errors
///
/// Returns `VerifyFailed` when `point` differs from `needed`.
fn holds<P: Bls24Params>(point: &G1<P>, needed: &G1<P>) -> Result<(), Error> {
  if point == needed {
    Ok(())
  } else {
    Err(Error::VerifyFailed)
  }
}
