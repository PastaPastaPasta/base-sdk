//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Differential checks of the prime fields against plain integers.

use bells::Bls24Params;
use bells::__private::{BaseField, Element, ScalarField, SignedField};
use crypto_bigint::{NonZero, U1024};
use ff::{Field as _, PrimeField};

/// The integers the fields are checked against, wider than any modulus.
type Int = U1024;

/// Bytes of an operand, a flag byte and a number.
pub const OPERAND_BYTES: usize = 1 + Int::BYTES;

/// Operands that one input holds.
const OPERANDS: usize = 16;

/// Operand flag for the negative of the number.
const FLAG_NEGATE: u8 = 0x01;

/// Bytes of the input that the reducing decoders read.
const REDUCED_BYTES: usize = 4 * Int::BYTES;

/// Returns the group order `r = u^8 - u^4 + 1` of the seed `u`. The harness
/// derives each modulus from the seed itself, apart from the crate.
fn order(seed: i64) -> Int {
  let u2 = Int::from_u64(seed.unsigned_abs()).wrapping_square();
  let u4 = u2.wrapping_square();
  u4.wrapping_square().wrapping_sub(&u4).wrapping_add(&Int::ONE)
}

/// Returns the prime `p = (u - 1)^2 r / 3 + u` of the seed `u`.
pub(crate) fn prime(seed: i64) -> Int {
  let less = i128::from(seed) - 1;
  let product = Int::from_u128((less / 3 * less).unsigned_abs()).wrapping_mul(&order(seed));
  let u = Int::from_u64(seed.unsigned_abs());
  if seed < 0 {
    product.wrapping_sub(&u)
  } else {
    product.wrapping_add(&u)
  }
}

/// Returns `value` as a modulus, one in place of zero.
fn modulus(value: Int) -> NonZero<Int> {
  NonZero::new(value).unwrap_or(NonZero::<Int>::ONE)
}

/// Splits `data` into [`OPERANDS`] operands, each a flag byte and
/// [`Int::BYTES`] big-endian bytes. The first two are zero where the input
/// ends. The input repeats in turn for the rest, so a short input still
/// feeds every operand.
fn operands(data: &[u8]) -> [(u8, [u8; Int::BYTES]); OPERANDS] {
  let mut operands = [(0u8, [0u8; Int::BYTES]); OPERANDS];
  let mut read = 0;
  for (operand, chunk) in operands.iter_mut().zip(data.chunks(OPERAND_BYTES)) {
    let mut bytes = [0u8; OPERAND_BYTES];
    bytes[..chunk.len()].copy_from_slice(chunk);
    operand.0 = bytes[0];
    operand.1.copy_from_slice(&bytes[1..]);
    read += 1;
  }
  let read = read.max(2);
  for index in read..OPERANDS {
    operands[index] = operands[index % read];
  }
  operands
}

/// Returns the operand `(flag, bytes)` modulo `m`, negated under
/// [`FLAG_NEGATE`].
fn reduce((flag, bytes): &(u8, [u8; Int::BYTES]), m: &NonZero<Int>) -> Int {
  let value = Int::from_be_slice(bytes).rem(m);
  if flag & FLAG_NEGATE == 0 {
    value
  } else {
    value.neg_mod(m)
  }
}

/// Returns the number big-endian `bytes` are, modulo `m`.
fn horner(bytes: &[u8], m: &NonZero<Int>) -> Int {
  bytes.iter().fold(Int::ZERO, |sum, byte| {
    sum.shl_vartime(8).wrapping_add(&Int::from_u8(*byte)).rem(m)
  })
}

/// Returns the number big-endian `bytes` are, at most [`Int::BYTES`] of them.
fn int(bytes: &[u8]) -> Int {
  let mut padded = [0u8; Int::BYTES];
  padded[Int::BYTES - bytes.len()..].copy_from_slice(bytes);
  Int::from_be_slice(&padded)
}

/// Returns the low `len` bytes of `value`, big-endian.
fn low_bytes(value: &Int, len: usize) -> [u8; Int::BYTES] {
  let mut out = [0u8; Int::BYTES];
  let bytes = value.to_be_bytes();
  out[Int::BYTES - len..].copy_from_slice(&bytes.as_ref()[Int::BYTES - len..]);
  out
}

#[expect(clippy::panic, reason = "a refused operand is a finding")]
fn panic_refused<T>(value: &Int) -> T {
  panic!("the field refuses {value:x}, a number below its modulus")
}

/// Returns the element of the base field of `P` that `value` is.
fn base<P: Bls24Params>(value: &Int) -> P::Fp {
  let bytes = low_bytes(value, P::Fp::BYTES);
  Option::from(P::Fp::from_be_bytes(&bytes[Int::BYTES - P::Fp::BYTES..])).unwrap_or_else(|| panic_refused(value))
}

/// Returns the number the element `value` of the base field of `P` is.
fn base_integer<P: Bls24Params>(value: &P::Fp) -> Int {
  let mut bytes = [0u8; Int::BYTES];
  value.write_be_bytes(&mut bytes[Int::BYTES - P::Fp::BYTES..]);
  Int::from_be_slice(&bytes)
}

/// Returns the scalar of `P` that `value` is.
fn scalar<P: Bls24Params>(value: &Int) -> P::Fr {
  let mut repr = <P::Fr as PrimeField>::Repr::default();
  let len = repr.as_ref().len();
  repr
    .as_mut()
    .copy_from_slice(&low_bytes(value, len)[Int::BYTES - len..]);
  Option::from(P::Fr::from_repr(repr)).unwrap_or_else(|| panic_refused(value))
}

/// Returns the number the scalar `value` of `P` is.
fn scalar_integer<P: Bls24Params>(value: &P::Fr) -> Int {
  let repr = value.to_repr();
  let mut bytes = [0u8; Int::BYTES];
  bytes[Int::BYTES - repr.as_ref().len()..].copy_from_slice(repr.as_ref());
  Int::from_be_slice(&bytes)
}

/// The base and scalar fields of `P` agree with the integers modulo their
/// moduli on the operands of `data`.
pub fn field<P: Bls24Params>(data: &[u8]) {
  let operands = operands(data);
  let reduced = data.get(..REDUCED_BYTES).unwrap_or(data);
  assert_base_field::<P>(&operands, reduced);
  assert_scalar_field::<P>(&operands, reduced);
}

/// Asserts the base field of `P` agrees with the integers modulo its prime.
fn assert_base_field<P: Bls24Params>(operands: &[(u8, [u8; Int::BYTES]); OPERANDS], reduced: &[u8]) {
  let p = modulus(prime(P::SEED));
  let [a, b] = [reduce(&operands[0], &p), reduce(&operands[1], &p)];
  let (x, y, integer) = (base::<P>(&a), base::<P>(&b), base_integer::<P>);
  assert_eq!(integer(&x), a, "round trip");
  assert_eq!(integer(&(x + y)), a.add_mod(&b, &p), "sum");
  assert_eq!(integer(&(x - y)), a.sub_mod(&b, &p), "difference");
  assert_eq!(integer(&-x), a.neg_mod(&p), "negative");
  assert_eq!(integer(&x.double()), a.double_mod(&p), "double");
  assert_eq!(integer(&(x * y)), a.mul_mod(&b, &p), "product");
  assert_eq!(integer(&x.square()), a.square_mod(&p), "square");
  let values = operands.each_ref().map(|operand| reduce(operand, &p));
  assert_sums_of_products::<P>(&values, &p);
  let inverse = Option::<P::Fp>::from(x.invert()).map(|inverse| integer(&inverse));
  assert_eq!(inverse, a.invert_mod(&p).into_option(), "inverse");
  assert_eq!(bool::from(x.is_odd()), a.is_odd().to_bool(), "parity");
  // As `p = 3 mod 4`, `-1` is no square, so `a` or `-a` has a root.
  match Option::<P::Fp>::from(x.sqrt()) {
    Some(root) => assert_eq!(integer(&root).square_mod(&p), a, "square root"),
    None => {
      let root = Option::<P::Fp>::from((-x).sqrt()).map(|root| integer(&root).square_mod(&p));
      assert_eq!(root, Some(a.neg_mod(&p)), "a non-square of no square negative");
    }
  }
  let bytes = &operands[0].1[Int::BYTES - P::Fp::BYTES..];
  let unreduced = int(bytes);
  let decoded = Option::<P::Fp>::from(P::Fp::from_be_bytes(bytes)).map(|x| integer(&x));
  assert_eq!(decoded, (unreduced < *p).then_some(unreduced), "decoding");
  let wide = integer(&P::Fp::from_be_bytes_reduced(reduced));
  assert_eq!(wide, horner(reduced, &p), "reducing decoding");
}

/// Asserts the sums of products of the base field of `P` agree with the
/// integers modulo its prime on the `values`.
fn assert_sums_of_products<P: Bls24Params>(values: &[Int; OPERANDS], p: &NonZero<Int>) {
  assert_sum_of_products::<P, 2, 0>(values, p);
  assert_sum_of_products::<P, 4, 0>(values, p);
  assert_sum_of_products::<P, 8, 0>(values, p);
  assert_sum_of_products::<P, 1, 1>(values, p);
  assert_sum_of_products::<P, 2, 2>(values, p);
  assert_sum_of_products::<P, 4, 4>(values, p);
  assert_sum_of_products::<P, 0, 3>(values, p);
  // Past the eight products that one interleaved sum holds.
  assert_sum_of_products::<P, 24, 0>(values, p);
  assert_sum_of_products::<P, 9, 15>(values, p);
}

/// Asserts the sum of `N` products of the base field of `P` less `Q` more is
/// that of the products of the `values`, taken in turn.
fn assert_sum_of_products<P: Bls24Params, const N: usize, const Q: usize>(values: &[Int; OPERANDS], p: &NonZero<Int>) {
  let pick = |index: usize| values[index % OPERANDS];
  let pair = |index: usize| (base::<P>(&pick(2 * index)), base::<P>(&pick(2 * index + 1)));
  let product = |index: usize| pick(2 * index).mul_mod(&pick(2 * index + 1), p);
  let plus: [(P::Fp, P::Fp); N] = core::array::from_fn(pair);
  let minus: [(P::Fp, P::Fp); Q] = core::array::from_fn(|index| pair(N + index));
  let sum = (0..N).fold(Int::ZERO, |sum, index| sum.add_mod(&product(index), p));
  let expected = (N..N + Q).fold(sum, |sum, index| sum.sub_mod(&product(index), p));
  let actual = base_integer::<P>(&P::Fp::sum_of_products(&plus, &minus));
  assert_eq!(actual, expected, "sum of {N} products less {Q}");
}

/// Asserts the scalar field of `P` agrees with the integers modulo its
/// order.
fn assert_scalar_field<P: Bls24Params>(operands: &[(u8, [u8; Int::BYTES]); OPERANDS], reduced: &[u8]) {
  let r = modulus(order(P::SEED));
  let [a, b] = [reduce(&operands[0], &r), reduce(&operands[1], &r)];
  let (x, y, integer) = (scalar::<P>(&a), scalar::<P>(&b), scalar_integer::<P>);
  assert_eq!(integer(&x), a, "round trip");
  assert_eq!(integer(&(x + y)), a.add_mod(&b, &r), "sum");
  assert_eq!(integer(&(x - y)), a.sub_mod(&b, &r), "difference");
  assert_eq!(integer(&-x), a.neg_mod(&r), "negative");
  assert_eq!(integer(&x.double()), a.double_mod(&r), "double");
  assert_eq!(integer(&(x * y)), a.mul_mod(&b, &r), "product");
  assert_eq!(integer(&x.square()), a.square_mod(&r), "square");
  let inverse = Option::<P::Fr>::from(x.invert()).map(|inverse| integer(&inverse));
  assert_eq!(inverse, a.invert_mod(&r).into_option(), "inverse");
  assert_eq!(bool::from(x.is_odd()), a.is_odd().to_bool(), "parity");
  // The multiplicative generator is no square, so `a` or `g a` has a root.
  match Option::<P::Fr>::from(x.sqrt()) {
    Some(root) => assert_eq!(integer(&root).square_mod(&r), a, "square root"),
    None => {
      let g = P::Fr::MULTIPLICATIVE_GENERATOR;
      let root = Option::<P::Fr>::from((g * x).sqrt()).map(|root| integer(&root).square_mod(&r));
      assert_eq!(
        root,
        Some(integer(&g).mul_mod(&a, &r)),
        "a non-square of no square multiple"
      );
    }
  }
  let mut repr = <P::Fr as PrimeField>::Repr::default();
  let len = repr.as_ref().len();
  repr.as_mut().copy_from_slice(&operands[0].1[Int::BYTES - len..]);
  let unreduced = int(&operands[0].1[Int::BYTES - len..]);
  let decoded = Option::<P::Fr>::from(P::Fr::from_repr(repr)).map(|x| integer(&x));
  assert_eq!(decoded, (unreduced < *r).then_some(unreduced), "decoding");
  let wide = integer(&P::Fr::from_be_bytes_reduced(reduced));
  assert_eq!(wide, horner(reduced, &r), "reducing decoding");
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::per_curve;

  use rstest::rstest;

  /// The moduli derived from the seeds are those of the fields, as minus one
  /// encodes as the modulus less one.
  #[rstest]
  fn moduli_are_those_of_the_curves() {
    fn check<P: Bls24Params>(_: &[u8]) {
      let (p, r) = (prime(P::SEED), order(P::SEED));
      assert_eq!(base_integer::<P>(&-P::Fp::ONE), p.wrapping_sub(&Int::ONE));
      assert_eq!(scalar_integer::<P>(&-P::Fr::ONE), r.wrapping_sub(&Int::ONE));
    }
    let curves: &[fn(&[u8])] = &per_curve!(@curves check);
    for check in curves {
      check(&[]);
    }
  }

  /// Inputs that depend on a seed alone pass on every curve, with operands
  /// of either flag.
  #[rstest]
  fn seeded_inputs_pass() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut input = [0u8; 1 + 4 * OPERAND_BYTES];
    for round in 0..300u32 {
      for byte in &mut input {
        state = state
          .wrapping_mul(0x5851_f42d_4c95_7f2d)
          .wrapping_add(0x1405_7b7e_f767_814f);
        *byte = (state >> 56) as u8;
      }
      input[0] = round as u8;
      // A third of the rounds keep the numbers within a few low bytes, so
      // their negatives sit just below the modulus.
      if round % 3 == 0 {
        for operand in input[1..].chunks_mut(OPERAND_BYTES) {
          operand[1..OPERAND_BYTES - 1 - (round as usize / 3) % 8].fill(0);
        }
      }
      per_curve!(field, &input);
    }
  }
}
