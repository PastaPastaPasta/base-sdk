//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Input flags and builders of keys and points that the targets share.

use bells::scheme::{PublicKey, SecretKey, Signature};
use bells::{Bls24Params, Error, G1, G2};
use ff::PrimeField;

/// Header flag that drops the last message from AggregateVerify.
pub const FLAG_SHORT: u8 = 0x08;

/// Header flag that adds the generator to the aggregate signature.
pub const FLAG_ALTER: u8 = 0x10;

/// Signer flag for the negative of the scalar.
pub const SIGNER_NEGATE: u8 = 0x01;

/// Signer flag that adds the signature of the signer to the aggregate.
pub const SIGNER_SIGNS: u8 = 0x08;

/// Returns the secret key of `scalar`, none for zero.
pub fn secret_key<P: Bls24Params>(scalar: &P::Fr) -> Option<SecretKey<P>> {
  SecretKey::from_bytes(scalar.to_repr().as_ref()).ok()
}

/// Returns the public key that `point` encodes.
pub fn public_key<P: Bls24Params>(point: &G2<P>) -> PublicKey<P> {
  PublicKey::from_bytes(&point.encode()).unwrap_or_else(|err| refused(&err))
}

/// Returns the signature that `point` encodes.
pub fn signature<P: Bls24Params>(point: &G1<P>) -> Signature<P> {
  Signature::from_bytes(&point.encode()).unwrap_or_else(|err| refused(&err))
}

#[expect(clippy::panic, reason = "a refused value is a finding")]
pub fn refused(err: &Error) -> ! {
  panic!("a value the harness built reads as {err:?}")
}
