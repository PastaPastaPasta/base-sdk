//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Parameters of a BLS24 curve.

use crate::field::SignedField;

use ff::PrimeField;
use subtle::{Choice, CtOption};
use zeroize::Zeroize;

use core::fmt::Debug;

/// The base field of a curve.
pub trait BaseField: SignedField {
  /// Bits of the modulus, `ceil(log2(p))`.
  const BITS: usize;

  /// Returns the number big-endian `bytes` are, modulo the modulus.
  fn from_be_bytes_reduced(bytes: &[u8]) -> Self;

  /// Returns a square root in constant time, none for a non-square.
  fn sqrt(&self) -> CtOption<Self>;

  /// `sgn0`, whether the number is odd.
  ///
  /// # References
  ///
  /// - Section 4.1, "The sgn0 Function", RFC 9380 <https://datatracker.ietf.org/doc/rfc9380>
  fn is_odd(&self) -> Choice;
}

/// The scalar field of a curve.
pub trait ScalarField: PrimeField<Repr: Zeroize> + Zeroize {
  /// Returns the number big-endian `bytes` are, modulo the group order.
  fn from_be_bytes_reduced(bytes: &[u8]) -> Self;
}

/// The definition of one BLS24 curve, by its seed.
///
/// The seed `x0` gives the group order `r = x0^8 - x0^4 + 1` and the prime
/// `p = (x0 - 1)^2 r / 3 + x0`, which is `3 mod 4`.
pub trait Bls24Params:
  'static + Copy + Debug + Default + Eq + core::hash::Hash + Send + Sync + crate::sealed::Sealed
{
  /// The base field.
  type Fp: BaseField;
  /// The scalar field, of the group order `r`.
  type Fr: ScalarField;

  /// The seed `x0`.
  const SEED: i64;
  /// A generator of the multiplicative group of the scalar field.
  const SCALAR_GENERATOR: u32;
}
