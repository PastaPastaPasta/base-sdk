//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Common test definitions.

use crate::curve::Projective;
use crate::encoding::lift_x;
use crate::field::{Element, SignedField};
use crate::group::{G2Curve, G1, G2};
use crate::pairing::{final_exponentiation, miller_loop};
use crate::params::{BaseField, Bls24Params};
use crate::prelude::*;
use crate::scheme::SecretKey;
use crate::tower::{Fp24, Fp4};

use crypto_bigint::U4096;
use ff::{Field, PrimeField};
use rand_core::Rng;

/// Declares the test `$name`, which runs `$assertion` once per curve.
macro_rules! per_curve {
  ($name:ident, $assertion:ident) => {
    #[rstest::rstest]
    #[cfg_attr(feature = "p509", case::p509($assertion::<$crate::p509::Params>))]
    fn $name(#[case] assertion: fn()) {
      assertion();
    }
  };
}

pub(crate) use per_curve;

/// A secret key that depends on `seed` alone.
pub(crate) fn key<P: Bls24Params>(seed: u8) -> SecretKey<P> {
  SecretKey::key_gen(&[seed; 32], None, b"").unwrap()
}

/// The pairing of one pair.
pub(crate) fn pairing<P: Bls24Params>(a: &G1<P>, b: &G2<P>) -> Fp24<P> {
  final_exponentiation(miller_loop(&[(*a, *b)]))
}

/// The element of the base field of a small number.
pub(crate) fn small<P: Bls24Params>(value: u64) -> P::Fp {
  P::Fp::from_be_bytes_reduced(&value.to_be_bytes())
}

/// Elements of the base field that depend on `count` alone.
pub(crate) fn sample_fp<P: Bls24Params>(count: usize) -> Vec<P::Fp> {
  let (mut rng, mut wide) = (TestRng(0), vec![0u8; 2 * P::Fp::BYTES]);
  (0..count)
    .map(|_| {
      rng.fill_bytes(&mut wide);
      P::Fp::from_be_bytes_reduced(&wide)
    })
    .collect()
}

pub(crate) fn sample_fp4<P: Bls24Params>(count: usize) -> Vec<Fp4<P>> {
  sample_fp::<P>(4 * count)
    .chunks(4)
    .map(|c| Fp4::from_coefficients([c[0], c[1], c[2], c[3]]))
    .collect()
}

pub(crate) fn sample_fp24<P: Bls24Params>(count: usize) -> Vec<Fp24<P>> {
  sample_fp4::<P>(6 * count)
    .chunks(6)
    .map(|a| Fp24::from_coefficients([a[0], a[1], a[2], a[3], a[4], a[5]]))
    .collect()
}

/// Points of the twist, outside G2 but by a chance of one in the cofactor.
pub(crate) fn sample_twist_points<P: Bls24Params>(count: usize) -> Vec<Projective<G2Curve<P>>> {
  sample_fp4::<P>(8 * count)
    .into_iter()
    .filter_map(|x| lift_x::<G2Curve<P>>(x, false).ok())
    .take(count)
    .collect()
}

/// Adds one to a big-endian number.
pub(crate) fn increment(bytes: &mut [u8]) {
  for byte in bytes.iter_mut().rev() {
    let (sum, carry) = byte.overflowing_add(1);
    *byte = sum;
    if !carry {
      return;
    }
  }
}

/// `p`, big-endian in [`SignedField::BYTES`] bytes.
pub(crate) fn modulus_be<P: Bls24Params>() -> Vec<u8> {
  let mut bytes = vec![0u8; P::Fp::BYTES];
  (-P::Fp::ONE).write_be_bytes(&mut bytes);
  increment(&mut bytes);
  bytes
}

/// `r`, big-endian in the bytes of a scalar.
pub(crate) fn order_be<P: Bls24Params>() -> Vec<u8> {
  let mut bytes = (-P::Fr::ONE).to_repr().as_ref().to_vec();
  increment(&mut bytes);
  bytes
}

/// The words of a big-endian number, least significant first.
pub(crate) fn be_words(bytes: &[u8]) -> Vec<u64> {
  bytes
    .rchunks(8)
    .map(|chunk| {
      let mut word = [0u8; 8];
      word[8 - chunk.len()..].copy_from_slice(chunk);
      u64::from_be_bytes(word)
    })
    .collect()
}

/// A big-endian number in an integer wide enough for `p^8`.
pub(crate) fn wide(bytes: &[u8]) -> U4096 {
  U4096::from_be_slice(&[&vec![0; U4096::BYTES - bytes.len()], bytes].concat())
}

/// `|x0 + offset|` for the seed `x0`.
pub(crate) fn seed_plus<P: Bls24Params>(offset: i64) -> U4096 {
  U4096::from((P::SEED + offset).unsigned_abs())
}

/// A fixed stream of bytes, for tests that need a `CryptoRng`.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct TestRng(pub(crate) u64);

impl rand_core::TryRng for TestRng {
  type Error = core::convert::Infallible;

  fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
    self.try_next_u64().map(|value| value as u32)
  }

  fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
    self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = self.0;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    Ok(z ^ (z >> 31))
  }

  fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
    for chunk in dst.chunks_mut(8) {
      let word = self.try_next_u64()?.to_le_bytes();
      chunk.copy_from_slice(&word[..chunk.len()]);
    }
    Ok(())
  }
}

impl rand_core::TryCryptoRng for TestRng {}

/// FNV-1a over the bytes a value hashes.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct Fnv(pub(crate) u64);

impl core::hash::Hasher for Fnv {
  fn finish(&self) -> u64 {
    self.0
  }

  fn write(&mut self, bytes: &[u8]) {
    for byte in bytes {
      self.0 = (self.0 ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3);
    }
  }
}

/// Draws zero bytes once, then those of `TestRng`.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct ZeroOnce(pub(crate) bool, pub(crate) TestRng);

impl rand_core::TryRng for ZeroOnce {
  type Error = core::convert::Infallible;

  fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
    self.1.try_next_u32()
  }

  fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
    self.1.try_next_u64()
  }

  fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
    if core::mem::replace(&mut self.0, true) {
      self.1.try_fill_bytes(dst)
    } else {
      dst.fill(0);
      Ok(())
    }
  }
}
