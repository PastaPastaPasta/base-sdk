//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Verification of any key, signature and message.

use crate::repr;

use bells::scheme::{PublicKey, Signature};
use bells::{Bls24Params, Error};

/// Verification takes any key, signature and message without panicking, and
/// the single, fast aggregate and aggregate verifiers agree on them.
pub fn verify<P: Bls24Params>(data: &[u8]) {
  let Some(pk) = repr::<P::G2Repr>(data) else {
    return;
  };
  let rest = &data[pk.as_ref().len()..];
  let Some(sig) = repr::<P::G1Repr>(rest) else {
    return;
  };
  let message = &rest[sig.as_ref().len()..];
  let (Ok(pk), Ok(sig)) = (PublicKey::<P>::from_bytes(&pk), Signature::<P>::from_bytes(&sig)) else {
    return;
  };
  let single = pk.verify(message, &sig);
  assert!(matches!(
    single,
    Ok(()) | Err(Error::PointAtInfinity | Error::VerifyFailed)
  ));
  assert_eq!(sig.fast_aggregate_verify(message, &[&pk]), single);
  assert_eq!(sig.aggregate_verify(&[message], &[&pk]), single);
}
