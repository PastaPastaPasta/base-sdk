//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Reading scalars and secret keys.

use crate::repr;

use bells::__private::ScalarField;
use bells::scheme::SecretKey;
use bells::{Bls24Params, G1, G2};
use ff::{Field, PrimeField};
use group::Group;
use rand_core::TryRng;
use zeroize::Zeroize;

/// Bytes a random scalar draws beyond its encoding, so that its reduction
/// is close to uniform.
const RANDOM_EXTRA_BYTES: usize = 16;

/// Secret keys read exactly the nonzero scalars of their length, scalars
/// read back to their bytes and keep the field laws, and random scalars and
/// points are reductions of the bytes their RNG gives.
pub fn scalar<P: Bls24Params>(data: &[u8])
where
  G1<P>: Group<Scalar = P::Fr>,
  G2<P>: Group<Scalar = P::Fr>,
  <P::Fr as PrimeField>::Repr: PartialEq,
{
  let len = <P::Fr as PrimeField>::Repr::default().as_ref().len();
  assert_random::<P>(data, len + RANDOM_EXTRA_BYTES);
  let parsed = read::<P>(data);
  let key = SecretKey::<P>::from_bytes(data);
  let expected = data.len() == len && parsed.is_some_and(|scalar: P::Fr| !bool::from(scalar.is_zero()));
  assert_eq!(key.is_ok(), expected, "secret keys read nonzero scalars alone");
  if let Ok(key) = key {
    assert_eq!(key.to_bytes().as_ref(), data, "a secret key writes its bytes");
  }
  if let Some(scalar) = parsed {
    assert_key_of::<P>(&scalar);
  }
  let (Some(a), Some(b)) = (parsed, data.get(len..).and_then(read::<P>)) else {
    return;
  };
  assert_eq!(Option::from(P::Fr::from_repr(a.to_repr())), Some(a));
  assert_eq!((a + b) - b, a);
  assert_eq!(a * b, b * a);
  assert_eq!(a * (b + P::Fr::ONE), a * b + a);
  match Option::<P::Fr>::from(a.invert()) {
    Some(inverse) => assert_eq!(a * inverse, P::Fr::ONE),
    None => assert!(bool::from(a.is_zero())),
  }
  let square = a.square();
  let root = Option::<P::Fr>::from(square.sqrt());
  assert!(root.is_some_and(|root| root.square() == square));
  assert_eq!(a.to_repr() == b.to_repr(), a == b, "encodings compare as scalars");
  assert_eq!([a, b].iter().sum::<P::Fr>(), a + b, "a sum of references");
  assert_eq!([a, b].iter().product::<P::Fr>(), a * b, "a product of references");
  assert_ratio(&a, &b);
}

/// Asserts a key holds `scalar` when it is nonzero and none exists for zero,
/// and that wiping the key leaves zero.
fn assert_key_of<P: Bls24Params>(scalar: &P::Fr) {
  let key = SecretKey::<P>::from_scalar(scalar);
  assert_eq!(
    key.is_ok(),
    !bool::from(scalar.is_zero()),
    "keys hold nonzero scalars alone"
  );
  if let Ok(mut key) = key {
    assert_eq!(key.as_scalar(), scalar, "a key holds its scalar");
    key.zeroize();
    assert!(bool::from(key.as_scalar().is_zero()), "a wiped key holds zero");
  }
}

/// Asserts `sqrt_ratio` of `num` and `div` keeps the contract of `ff`.
fn assert_ratio<F: Field>(num: &F, div: &F) {
  let (is_square, root) = F::sqrt_ratio(num, div);
  let ratio = Option::<F>::from(div.invert()).map(|inverse| *num * inverse);
  if bool::from(num.is_zero()) {
    assert!(bool::from(is_square) && bool::from(root.is_zero()), "the root of zero");
  } else if let Some(ratio) = ratio {
    let has_root = bool::from(ratio.sqrt().is_some());
    assert_eq!(bool::from(is_square), has_root, "a ratio is a square");
    let squared = root.square() * Option::<F>::from(ratio.invert()).unwrap_or(F::ZERO);
    if has_root {
      assert_eq!(squared, F::ONE, "the root of a square ratio");
    } else {
      assert!(bool::from(squared.sqrt().is_none()), "the root of a non-square ratio");
    }
  } else {
    assert!(
      !bool::from(is_square) && bool::from(root.is_zero()),
      "a ratio over zero"
    );
  }
}

/// An RNG that gives the bytes of the input once, then fails.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct InputRng<'a>(&'a [u8]);

/// The failure of [`InputRng`] once its bytes run out.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Exhausted;

impl core::fmt::Display for Exhausted {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.write_str("the input ran out")
  }
}

impl core::error::Error for Exhausted {}

impl TryRng for InputRng<'_> {
  type Error = Exhausted;

  fn try_next_u32(&mut self) -> Result<u32, Exhausted> {
    let mut bytes = [0; 4];
    self.try_fill_bytes(&mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
  }

  fn try_next_u64(&mut self) -> Result<u64, Exhausted> {
    let mut bytes = [0; 8];
    self.try_fill_bytes(&mut bytes)?;
    Ok(u64::from_le_bytes(bytes))
  }

  fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Exhausted> {
    let (taken, rest) = self.0.split_at_checked(dst.len()).ok_or(Exhausted)?;
    dst.copy_from_slice(taken);
    self.0 = rest;
    Ok(())
  }
}

/// Asserts a random scalar is the reduction of the first `wide` bytes of
/// `data`, and a random point a generator times the first nonzero one.
fn assert_random<P: Bls24Params>(data: &[u8], wide: usize)
where
  G1<P>: Group<Scalar = P::Fr>,
  G2<P>: Group<Scalar = P::Fr>,
{
  let mut draws = data.chunks_exact(wide).map(P::Fr::from_be_bytes_reduced);
  let scalar = P::Fr::try_random(&mut InputRng(data)).ok();
  assert_eq!(scalar, draws.clone().next(), "a random scalar");
  let nonzero = draws.find(|scalar| !bool::from(scalar.is_zero()));
  let point = G1::<P>::try_random(&mut InputRng(data)).ok();
  assert_eq!(
    point,
    nonzero.map(|scalar| G1::<P>::generator() * scalar),
    "a random point in G1"
  );
  let point = G2::<P>::try_random(&mut InputRng(data)).ok();
  assert_eq!(
    point,
    nonzero.map(|scalar| G2::<P>::generator() * scalar),
    "a random point in G2"
  );
}

/// Reads the scalar at the start of `data`, none when too short or not below
/// the order.
fn read<P: Bls24Params>(data: &[u8]) -> Option<P::Fr> {
  repr::<<P::Fr as PrimeField>::Repr>(data).and_then(|repr| P::Fr::from_repr(repr).into())
}
