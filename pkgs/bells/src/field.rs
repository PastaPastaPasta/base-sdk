//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Prime fields and quadratic extensions of a BLS24 curve.

use crate::macros::{impl_coefficient_ops, impl_monty_ops};
use crate::monty;
use crate::params::{BaseField, Bls24Params, ScalarField, Svdw, Twist};
use crate::prelude::*;

use crypto_bigint::modular::{ConstMontyForm, ConstMontyParams, ConstPrimeMontyParams, FixedMontyParams, PrimeParams};
use crypto_bigint::{JacobiSymbol, Limb, NonZero, Uint};
use ff::{Field, PrimeField};
use rand_core::TryRng;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeGreater, CtOption};
use zeroize::{Zeroize, Zeroizing};

use core::fmt::{Debug, Formatter, Result as FmtResult};
use core::hash::Hash;
use core::marker::PhantomData;
use core::ops;

/// An element of the base field or of one of its extensions.
pub trait Element:
  'static
  + Copy
  + Debug
  + Default
  + Eq
  + Hash
  + Send
  + Sync
  + ConditionallySelectable
  + ConstantTimeEq
  + ops::Add<Output = Self>
  + ops::Sub<Output = Self>
  + ops::Mul<Output = Self>
  + ops::Neg<Output = Self>
{
  const ZERO: Self;
  const ONE: Self;

  fn invert(&self) -> CtOption<Self>;

  /// Returns `a * b + c * d`.
  fn sum_of_two_products(a: Self, b: Self, c: Self, d: Self) -> Self {
    a * b + c * d
  }

  fn square(&self) -> Self {
    *self * *self
  }

  fn double(&self) -> Self {
    *self + *self
  }

  fn is_zero(&self) -> Choice {
    self.ct_eq(&Self::ZERO)
  }

  /// Returns the power to `exp`, given as words least significant first. The
  /// steps taken depend on `exp`.
  #[cfg(all(test, feature = "p509"))]
  fn pow_vartime(&self, exp: &[u64]) -> Self {
    let mut power = Self::ONE;
    for word in exp.iter().rev() {
      for bit in (0..64).rev() {
        power = power.square();
        if (word >> bit) & 1 == 1 {
          power = power * *self;
        }
      }
    }
    power
  }
}

/// Inverts each nonzero value of `values`, with one inversion for all.
///
/// # References
///
/// - Section 10.3.1, "Speeding the Pollard and Elliptic Curve Methods of Factorization", Mathematics of Computation 48 (1987) <https://doi.org/10.1090/S0025-5718-1987-0866113-7>
pub(crate) fn batch_invert<F: Element>(values: &mut [F]) {
  let nonzero = |value: &F| F::conditional_select(value, &F::ONE, value.is_zero());
  let mut product = F::ONE;
  let mut products = Vec::with_capacity(values.len());
  for value in values.iter() {
    products.push(product);
    product = product * nonzero(value);
  }
  let mut inverse = product.invert().unwrap_or(F::ZERO);
  for (value, product) in values.iter_mut().zip(products).rev() {
    let next = inverse * nonzero(value);
    *value = F::conditional_select(&(inverse * product), &F::ZERO, value.is_zero());
    inverse = next;
  }
}

/// A field with square roots, whose elements have an encoding and a sign.
///
/// # References
///
/// - Section 5.1, "Parameters and Notation", draft-irtf-cfrg-pairing-friendly-curves-16 <https://datatracker.ietf.org/doc/draft-irtf-cfrg-pairing-friendly-curves/16/>
pub trait SignedField: Element {
  /// Bytes of an encoded element.
  const BYTES: usize;

  /// `1 / 2`
  const ONE_HALF: Self;

  /// `OS2FE` of [`Self::BYTES`] bytes, none when a coefficient is not below
  /// the modulus or the length is wrong.
  fn from_be_bytes(bytes: &[u8]) -> CtOption<Self>;

  /// Writes [`Self::BYTES`] bytes, the highest coefficient first.
  fn write_be_bytes(&self, out: &mut [u8]);

  /// Returns a square root, none for a non-square, in time that varies with
  /// the element.
  fn sqrt_vartime(&self) -> Option<Self>;

  /// `sign_GF_p` over the coefficients of the element.
  fn is_larger_than_negative(&self) -> Choice;
}

/// Names the base field and the non-residue of a quadratic extension.
pub trait QuadraticConfig: 'static + Copy + Debug + Default + Eq + Hash + Send + Sync {
  /// The field the extension is built over.
  type Base: Element;

  /// Returns `a` times the element whose square root the extension adjoins.
  fn mul_by_non_residue(a: Self::Base) -> Self::Base;

  /// Returns `a * b`, by the method of Karatsuba.
  fn mul(a: Quadratic<Self>, b: Quadratic<Self>) -> Quadratic<Self> {
    let low = a.c0 * b.c0;
    let high = a.c1 * b.c1;
    let cross = (a.c0 + a.c1) * (b.c0 + b.c1) - low - high;
    Quadratic::new(low + Self::mul_by_non_residue(high), cross)
  }

  /// Returns `a * b + c * d`.
  fn sum_of_two_products(
    a: Quadratic<Self>,
    b: Quadratic<Self>,
    c: Quadratic<Self>,
    d: Quadratic<Self>,
  ) -> Quadratic<Self> {
    a * b + c * d
  }

  /// Returns `a^2`, by two products.
  fn square(a: Quadratic<Self>) -> Quadratic<Self> {
    let product = a.c0 * a.c1;
    let c0 = (a.c0 + a.c1) * (a.c0 + Self::mul_by_non_residue(a.c1)) - product - Self::mul_by_non_residue(product);
    Quadratic::new(c0, product.double())
  }
}

/// The element `c0 + c1 * j` of a quadratic extension, where `j^2` is the
/// non-residue.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Quadratic<C: QuadraticConfig> {
  pub(crate) c0: C::Base,
  pub(crate) c1: C::Base,
}

impl<C: QuadraticConfig> Quadratic<C> {
  pub(crate) const fn new(c0: C::Base, c1: C::Base) -> Self {
    Self { c0, c1 }
  }

  /// Returns `c0 - c1 * j`.
  pub(crate) fn conjugate(&self) -> Self {
    Self::new(self.c0, -self.c1)
  }

  pub(crate) fn mul_by_base(&self, factor: C::Base) -> Self {
    Self::new(self.c0 * factor, self.c1 * factor)
  }

  /// Returns `c0^2 - c1^2 * j^2`.
  fn norm(&self) -> C::Base {
    self.c0.square() - C::mul_by_non_residue(self.c1.square())
  }
}

impl_coefficient_ops!([C: QuadraticConfig] Quadratic<C> { c0, c1 });

impl<C: QuadraticConfig> ops::Mul for Quadratic<C> {
  type Output = Self;

  fn mul(self, rhs: Self) -> Self {
    C::mul(self, rhs)
  }
}

impl<C: QuadraticConfig> Element for Quadratic<C> {
  const ZERO: Self = Self::new(C::Base::ZERO, C::Base::ZERO);
  const ONE: Self = Self::new(C::Base::ONE, C::Base::ZERO);

  fn invert(&self) -> CtOption<Self> {
    self
      .norm()
      .invert()
      .map(|norm_inverse| Self::new(self.c0 * norm_inverse, -(self.c1 * norm_inverse)))
  }

  fn sum_of_two_products(a: Self, b: Self, c: Self, d: Self) -> Self {
    C::sum_of_two_products(a, b, c, d)
  }

  fn square(&self) -> Self {
    C::square(*self)
  }
}

impl<C: QuadraticConfig> SignedField for Quadratic<C>
where
  C::Base: SignedField,
{
  const BYTES: usize = 2 * C::Base::BYTES;
  const ONE_HALF: Self = Self::new(C::Base::ONE_HALF, C::Base::ZERO);

  fn from_be_bytes(bytes: &[u8]) -> CtOption<Self> {
    let (high, low) = bytes.split_at(bytes.len() / 2);
    C::Base::from_be_bytes(low).and_then(|c0| C::Base::from_be_bytes(high).map(|c1| Self::new(c0, c1)))
  }

  fn write_be_bytes(&self, out: &mut [u8]) {
    let (high, low) = out.split_at_mut(C::Base::BYTES);
    self.c1.write_be_bytes(high);
    self.c0.write_be_bytes(low);
  }

  /// The root by the norm and square roots in the base field.
  fn sqrt_vartime(&self) -> Option<Self> {
    let (a0, a1) = (self.c0, self.c1);
    if bool::from(a1.is_zero()) {
      if let Some(root) = a0.sqrt_vartime() {
        return Some(Self::new(root, C::Base::ZERO));
      }
      let non_residue_inverse = Option::<C::Base>::from(C::mul_by_non_residue(C::Base::ONE).invert())?;
      return (a0 * non_residue_inverse)
        .sqrt_vartime()
        .map(|root| Self::new(C::Base::ZERO, root));
    }
    let s = self.norm().sqrt_vartime()?;
    [(a0 + s) * C::Base::ONE_HALF, (a0 - s) * C::Base::ONE_HALF]
      .into_iter()
      .find_map(|candidate| {
        let x = candidate.sqrt_vartime()?;
        let inverse = Option::<C::Base>::from(x.double().invert())?;
        let root = Self::new(x, a1 * inverse);
        (root.square() == *self).then_some(root)
      })
  }

  fn is_larger_than_negative(&self) -> Choice {
    Choice::conditional_select(
      &self.c1.is_larger_than_negative(),
      &self.c0.is_larger_than_negative(),
      self.c1.is_zero(),
    )
  }
}

/// Returns the number big-endian `bytes` are, none when it reaches the
/// modulus. The bytes may be secret, so the number is wiped.
fn read_be<M: ConstMontyParams<L>, const L: usize>(bytes: &[u8]) -> CtOption<ConstMontyForm<M, L>> {
  let mut value = Uint::<L>::from_be_slice_truncated(bytes, Uint::<L>::BITS);
  let below = M::PARAMS.modulus().as_ref().ct_gt(&value);
  let element = CtOption::new(ConstMontyForm::new(&value), below);
  value.zeroize();
  element
}

/// Returns the number big-endian `bytes` are, modulo the modulus, from chunks
/// of `chunk_len` bytes. The bytes may be secret, so each chunk read is wiped.
fn reduce_be<M: ConstMontyParams<L>, const L: usize>(bytes: &[u8], chunk_len: usize) -> ConstMontyForm<M, L> {
  let read = |chunk: &[u8]| {
    let mut value = Uint::<L>::from_be_slice_truncated(chunk, Uint::<L>::BITS);
    let part = ConstMontyForm::<M, L>::new(&value);
    value.zeroize();
    part
  };
  let shift = ConstMontyForm::new(&Uint::from_u64(256)).pow_vartime(&crypto_bigint::U64::from_u64(chunk_len as u64));
  let (first, rest) = bytes.split_at(bytes.len() % chunk_len);
  let mut acc = read(first);
  for chunk in rest.chunks(chunk_len) {
    let mut part = read(chunk);
    let mut next = acc * shift + part;
    core::mem::swap(&mut acc, &mut next);
    next.zeroize();
    part.zeroize();
  }
  acc
}

/// Writes the big-endian bytes of `element` over the whole of `out`. The
/// element may be secret, so the copies are wiped.
fn write_be<M: ConstMontyParams<L>, const L: usize>(element: &ConstMontyForm<M, L>, out: &mut [u8]) {
  let mut value = element.retrieve();
  let mut encoded = value.to_be_bytes();
  out.copy_from_slice(&encoded.as_ref()[Uint::<L>::BYTES - out.len()..]);
  encoded.zeroize();
  value.zeroize();
}

/// Returns `a * b`, a product within `L` words.
const fn mul<const L: usize>(a: &Uint<L>, b: &Uint<L>) -> Uint<L> {
  a.checked_mul(b).expect_copied("a modulus fits the words of its field")
}

/// Returns the group order `r = x0^8 - x0^4 + 1` of the seed `x0`.
const fn order<const L: usize>(seed: i64) -> Uint<L> {
  let x0 = seed.unsigned_abs() as u128;
  let x0_2 = Uint::from_u128(x0 * x0);
  let x0_4 = mul(&x0_2, &x0_2);
  mul(&x0_4, &x0_4).wrapping_sub(&x0_4).wrapping_add(&Uint::ONE)
}

/// Returns the prime `p = (x0 - 1)^2 r / 3 + x0` of the seed `x0`, which is
/// `1 mod 3`.
const fn prime<const L: usize>(seed: i64) -> Uint<L> {
  let less = seed as i128 - 1;
  assert!(less % 3 == 0, "the seed is 1 mod 3");
  let product = mul(&Uint::from_u128((less / 3 * less) as u128), &order(seed));
  let x0 = Uint::from_u64(seed.unsigned_abs());
  if seed < 0 {
    product.wrapping_sub(&x0)
  } else {
    product.wrapping_add(&x0)
  }
}

/// Returns the last `N` big-endian bytes of `value`.
pub(crate) const fn be_bytes<const N: usize, const L: usize>(value: &Uint<L>) -> [u8; N] {
  const { assert!(N <= Uint::<L>::BYTES, "the bytes fit the number") };
  let (mut out, bytes) = ([0; N], value.to_be_bytes());
  let bytes = bytes.as_slice();
  let mut i = 0;
  while i < N {
    out[i] = bytes[bytes.len() - N + i];
    i += 1;
  }
  out
}

/// The prime `p` of the curve `P`, as the modulus of its base field.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Prime<P>(PhantomData<P>);

impl<P: Bls24Params, const L: usize> ConstMontyParams<L> for Prime<P> {
  const LIMBS: usize = L;
  const PARAMS: FixedMontyParams<L> =
    FixedMontyParams::new_vartime(prime(P::SEED).to_odd().expect_copied("a prime is odd"));
}

/// The group order `r` of the curve `P`, as the modulus of its scalar field.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Order<P>(PhantomData<P>);

impl<P: Bls24Params, const L: usize> ConstMontyParams<L> for Order<P> {
  const LIMBS: usize = L;
  const PARAMS: FixedMontyParams<L> =
    FixedMontyParams::new_vartime(order(P::SEED).to_odd().expect_copied("a prime is odd"));
}

impl<P: Bls24Params, const L: usize> ConstPrimeMontyParams<L> for Order<P> {
  const PRIME_PARAMS: PrimeParams<L> =
    PrimeParams::new_vartime(&<Self as ConstMontyParams<L>>::PARAMS, P::SCALAR_GENERATOR);
}

/// An element of the base field of the curve `P`, on `L` words.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Fp<P: Bls24Params, const L: usize>(ConstMontyForm<Prime<P>, L>);

impl<P: Bls24Params, const L: usize> Fp<P, L> {
  /// `p`, which is `3 mod 4`.
  pub(crate) const MODULUS: Uint<L> = {
    let p = *<Prime<P> as ConstMontyParams<L>>::PARAMS.modulus().as_ref();
    assert!(p.as_words()[0] % 4 == 3, "the prime is 3 mod 4");
    p
  };

  /// `(p - 1) / 2`
  const HALF: Uint<L> = Self::MODULUS.shr_vartime(1);

  /// `(p + 1) / 4`
  const SQRT_EXPONENT: Uint<L> = Self::MODULUS.shr_vartime(2).wrapping_add(&Uint::ONE);

  /// Returns the element of a number below `p`, given as `16 * L` hex digits.
  pub(crate) const fn from_be_hex(hex: &str) -> Self {
    Self(ConstMontyForm::new(&Uint::from_be_hex(hex)))
  }

  pub(crate) const fn to_uint(self) -> Uint<L> {
    self.0.retrieve()
  }

  /// Returns a small number in Montgomery form.
  const fn monty(value: i64) -> ConstMontyForm<Prime<P>, L> {
    let magnitude = ConstMontyForm::new(&Uint::from_u64(value.unsigned_abs()));
    if value < 0 {
      magnitude.neg()
    } else {
      magnitude
    }
  }

  /// Returns `(1 + u)^exp` as the coefficients of `c0 + c1 u`. As
  /// `(1 + u)^2 = 2 u`, the power is `(2 u)^(exp / 2)` times `1` or `1 + u`.
  const fn pow_of_one_plus_u(exp: &Uint<L>) -> [Self; 2] {
    let (halved, zero) = (exp.shr_vartime(1), ConstMontyForm::ZERO);
    let scale = Self::monty(2).pow_vartime(&halved);
    let [c0, c1] = match halved.as_words()[0] % 4 {
      0 => [scale, zero],
      1 => [zero, scale],
      2 => [scale.neg(), zero],
      _ => [zero, scale.neg()],
    };
    if exp.as_words()[0] % 2 == 1 {
      [Self(c0.sub(&c1)), Self(c0.add(&c1))]
    } else {
      [Self(c0), Self(c1)]
    }
  }

  /// Returns the product of `a` and `b` in `Fp2`.
  const fn mul2(a: &[ConstMontyForm<Prime<P>, L>; 2], b: &[Self; 2]) -> [ConstMontyForm<Prime<P>, L>; 2] {
    [
      a[0].mul(&b[0].0).sub(&a[1].mul(&b[1].0)),
      a[0].mul(&b[1].0).add(&a[1].mul(&b[0].0)),
    ]
  }

  /// Returns `x^3 + b`.
  const fn g(x: ConstMontyForm<Prime<P>, L>) -> ConstMontyForm<Prime<P>, L> {
    x.square().mul(&x).add(&Self::monty(P::B))
  }

  /// Returns the constants of the map for `Z = z`, none when `z` fails a
  /// criterion of section 6.6.1 of RFC 9380.
  const fn svdw(z: i64) -> Option<Svdw<Self>> {
    let z = Self::monty(z);
    let (c1, c2) = (Self::g(z), z.div_by_2().neg());
    let three_z2 = z.square().mul(&Self::monty(3));
    let c4 = c1
      .double()
      .double()
      .neg()
      .mul(&three_z2.invert().expect_copied("Z is nonzero"));
    // Criteria 1 to 3 ask that `1 / c4` is a nonzero square. As `-3` is a
    // square modulo `p`, `c1` is then a square, which meets criterion 4.
    if !matches!(c4.jacobi_symbol_vartime(), JacobiSymbol::One) {
      return None;
    }
    let c3 = c1.mul(&three_z2).neg().pow_vartime(&Self::SQRT_EXPONENT);
    let c3 = if c3.retrieve().as_words()[0] % 2 == 1 {
      c3.neg()
    } else {
      c3
    };
    Some(Svdw {
      z: Self(z),
      c1: Self(c1),
      c2: Self(c2),
      c3: Self(c3),
      c4: Self(c4),
    })
  }
}

impl<P: Bls24Params, const L: usize> Hash for Fp<P, L> {
  fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
    self.to_uint().as_words().hash(state);
  }
}

impl_monty_ops!([P: Bls24Params, const L: usize] Fp<P, L>);

impl<P: Bls24Params, const L: usize> Element for Fp<P, L> {
  const ZERO: Self = Self(ConstMontyForm::ZERO);
  const ONE: Self = Self(ConstMontyForm::ONE);

  fn invert(&self) -> CtOption<Self> {
    CtOption::from(self.0.invert()).map(Self)
  }

  fn square(&self) -> Self {
    Self(monty::square(&self.0))
  }

  fn double(&self) -> Self {
    Self(monty::double(&self.0))
  }
}

impl<P: Bls24Params, const L: usize> SignedField for Fp<P, L> {
  const BYTES: usize = {
    let bytes = Self::BITS.div_ceil(8);
    assert!(
      8 * bytes - Self::BITS >= 3,
      "the flags of an encoding fit above the prime"
    );
    bytes
  };
  const ONE_HALF: Self = Self(ConstMontyForm::ONE.div_by_2());

  fn from_be_bytes(bytes: &[u8]) -> CtOption<Self> {
    if bytes.len() != Self::BYTES {
      return CtOption::new(Self::ZERO, Choice::from(0));
    }
    read_be(bytes).map(Self)
  }

  fn write_be_bytes(&self, out: &mut [u8]) {
    write_be(&self.0, out);
  }

  fn sqrt_vartime(&self) -> Option<Self> {
    self.sqrt().into()
  }

  fn is_larger_than_negative(&self) -> Choice {
    self.to_uint().ct_gt(&Self::HALF)
  }
}

impl<P: Bls24Params, const L: usize> BaseField for Fp<P, L> {
  const BITS: usize = Self::MODULUS.bit_width_vartime() as usize;

  const B: Self = Self(Self::monty(P::B));

  const TWIST_B: [Self; 4] = {
    let half = Self(Self::B.0.div_by_2());
    match P::TWIST {
      // `1 / v` is `(1 - u) v / 2`.
      Twist::D => [Self::ZERO, Self::ZERO, half, Self(half.0.neg())],
      Twist::M => [Self::ZERO, Self::ZERO, Self::B, Self::ZERO],
    }
  };

  /// `(t / f - 1) / 2`, for the trace `t = x0 + 1` and the `f` of
  /// `4 p = t^2 + 3 f^2`.
  ///
  /// # References
  ///
  /// - Equation 1, "Attractive Subfamilies of BLS Curves for Implementing High-Security Pairings", IACR ePrint 2011/465 <https://eprint.iacr.org/2011/465>
  const BETA: Self = {
    let (one, x0) = (ConstMontyForm::ONE, Self::monty(P::SEED));
    let three_f = x0.sub(&one).mul(&x0.square().square().double().sub(&one));
    let f_inverse = Self::monty(3).mul(&three_f.invert().expect_copied("f is nonzero"));
    Self(x0.add(&one).mul(&f_inverse).sub(&one).div_by_2())
  };

  /// `(1 + u)^((p - 1) / 2)`
  const FROBENIUS_V: [Self; 2] = Self::pow_of_one_plus_u(&Self::HALF);

  /// `(1 + u)^((p - 7) / 12)`, as `w^6 = v` and `p` is `7 mod 12`.
  const FROBENIUS_W: [Self; 2] = {
    let (quotient, remainder) = Self::MODULUS.div_rem_limb(NonZero::<Limb>::new_unwrap(Limb(12)));
    assert!(remainder.0 == 7, "the prime is 7 mod 12");
    Self::pow_of_one_plus_u(&quotient)
  };

  /// The coefficient of `w^k` takes `w^(k (p - 1))`, which is `v^k` times
  /// the power `k` of [`Self::FROBENIUS_W`]. Each pair of `v` gives `1 + u`,
  /// and the odd `v` left swaps the halves of the coefficient.
  const FROBENIUS: [[[Self; 2]; 2]; 6] = {
    let one_plus_u = [Self::ONE, Self::ONE];
    let mut factors = [[[Self::ZERO; 2]; 2]; 6];
    let mut first = [ConstMontyForm::ONE, ConstMontyForm::ZERO];
    let mut k = 0;
    while k < 6 {
      // The second half holds `v`, whose power to `p` adds a factor of
      // `FROBENIUS_V`. Times the odd `v`, it lands on `1 + u`.
      let mut second = Self::mul2(&first, &Self::FROBENIUS_V);
      if k % 2 == 1 {
        second = Self::mul2(&second, &one_plus_u);
      }
      factors[k] = [[Self(first[0]), Self(first[1])], [Self(second[0]), Self(second[1])]];
      first = Self::mul2(&first, &Self::FROBENIUS_W);
      if k % 2 == 1 {
        first = Self::mul2(&first, &one_plus_u);
      }
      k += 1;
    }
    factors
  };

  const SVDW: Svdw<Self> = {
    let mut ctr = 1;
    loop {
      if let Some(map) = Self::svdw(ctr) {
        break map;
      }
      if let Some(map) = Self::svdw(-ctr) {
        break map;
      }
      ctr += 1;
    }
  };

  fn from_be_bytes_reduced(bytes: &[u8]) -> Self {
    Self(reduce_be(bytes, Self::BYTES))
  }

  /// The products of one sign interleave with one reduction while their sum
  /// stays below the modulus times the Montgomery radix. That spares the sums
  /// and reductions of each product apart.
  ///
  /// # References
  ///
  /// - Algorithm 2, "Efficient Algorithms for Large Prime Characteristic Fields
  ///   and Their Application to Bilinear Pairings", IACR ePrint 2022/367 <https://eprint.iacr.org/2022/367>
  fn sum_of_products<const N: usize, const M: usize>(plus: &[(Self, Self); N], minus: &[(Self, Self); M]) -> Self {
    let mut added = [(ConstMontyForm::ZERO, ConstMontyForm::ZERO); N];
    for (form, (a, b)) in added.iter_mut().zip(plus) {
      *form = (a.0, b.0);
    }
    let mut taken = [(ConstMontyForm::ZERO, ConstMontyForm::ZERO); M];
    for (form, (a, b)) in taken.iter_mut().zip(minus) {
      *form = (a.0, b.0);
    }
    Self(monty::sum_of_products(&added, &taken))
  }

  /// The power to `(p + 1) / 4`, timed by the public exponent alone.
  fn sqrt(&self) -> CtOption<Self> {
    let root = Self(monty::pow_vartime(&self.0, &Self::SQRT_EXPONENT));
    CtOption::new(root, root.square().ct_eq(self))
  }

  fn is_odd(&self) -> Choice {
    self.to_uint().is_odd().into()
  }
}

/// A scalar of the curve `P`, on `L` words, encoded in `N` bytes.
///
/// Scalars may be secret keys or shares. Every operation runs in constant
/// time, equality included, and `Debug` prints nothing of the value.
#[derive(Clone, Copy, Default)]
pub struct Fr<P: Bls24Params, const L: usize, const N: usize>(ConstMontyForm<Order<P>, L>);

impl<P: Bls24Params, const L: usize, const N: usize> Fr<P, L, N> {
  /// `r`, of `N` bytes.
  pub(crate) const ORDER: Uint<L> = {
    let r = *<Order<P> as ConstMontyParams<L>>::PARAMS.modulus().as_ref();
    assert!(
      r.bit_width_vartime().div_ceil(8) as usize == N,
      "a scalar takes `N` bytes"
    );
    r
  };

  /// `0x` and the big-endian hex digits of `r`, padded to 128 digits.
  const ORDER_HEX: [u8; 130] = {
    let (mut hex, bytes) = ([b'0'; 130], Self::ORDER.to_be_bytes());
    let bytes = bytes.as_slice();
    hex[1] = b'x';
    let mut i = 0;
    while i < bytes.len() {
      let at = 130 - 2 * (bytes.len() - i);
      hex[at] = b"0123456789abcdef"[(bytes[i] >> 4) as usize];
      hex[at + 1] = b"0123456789abcdef"[(bytes[i] & 0xf) as usize];
      i += 1;
    }
    hex
  };

  /// `r - 2`
  const INVERSE_EXPONENT: Uint<L> = Self::ORDER.wrapping_sub(&Uint::from_u64(2));

  /// `2^s` for the 2-adicity `s` of `r - 1`, below `2^64`.
  const TWO_POWER: crypto_bigint::U64 = Uint::ONE.shl_vartime(<Self as PrimeField>::S);

  /// The generator in Montgomery form.
  const GENERATOR: ConstMontyForm<Order<P>, L> = ConstMontyForm::new(&Uint::from_u32(P::SCALAR_GENERATOR));

  /// A root of unity of order `2^s`, in Montgomery form.
  const ROOT: ConstMontyForm<Order<P>, L> =
    Self::GENERATOR.pow_vartime(<Order<P> as ConstPrimeMontyParams<L>>::PRIME_PARAMS.t().as_ref());
}

impl<P: Bls24Params, const L: usize, const N: usize> Debug for Fr<P, L, N> {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    f.write_str("Fr(..)")
  }
}

impl<P: Bls24Params, const L: usize, const N: usize> PartialEq for Fr<P, L, N> {
  fn eq(&self, other: &Self) -> bool {
    self.ct_eq(other).into()
  }
}

impl<P: Bls24Params, const L: usize, const N: usize> Eq for Fr<P, L, N> {}

impl<P: Bls24Params, const L: usize, const N: usize> Zeroize for Fr<P, L, N> {
  fn zeroize(&mut self) {
    self.0.zeroize();
  }
}

impl<P: Bls24Params, const L: usize, const N: usize> From<u64> for Fr<P, L, N> {
  fn from(value: u64) -> Self {
    Self(ConstMontyForm::new(&Uint::from_u64(value)))
  }
}

impl_monty_ops!([P: Bls24Params, const L: usize, const N: usize] Fr<P, L, N>);

crate::util::impl_ref_ops!(
  [P: Bls24Params, const L: usize, const N: usize] Fr<P, L, N>:
  Add add AddAssign add_assign,
  Sub sub SubAssign sub_assign,
  Mul mul MulAssign mul_assign,
);
crate::util::impl_folds!(
  [P: Bls24Params, const L: usize, const N: usize] Fr<P, L, N>:
  Sum sum Add add <Self as Field>::ZERO,
  Product product Mul mul <Self as Field>::ONE,
);

impl<P: Bls24Params, const L: usize, const N: usize> Field for Fr<P, L, N> {
  const ZERO: Self = Self(ConstMontyForm::ZERO);
  const ONE: Self = Self(ConstMontyForm::ONE);

  fn try_random<R: TryRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
    const { assert!(N <= 64, "a wide scalar fits 80 bytes") };
    // The buffer is wiped on drop, after an error of `rng` as well.
    let mut wide = Zeroizing::new([0u8; 80]);
    let wide = &mut wide[..N + 16];
    rng.try_fill_bytes(wide)?;
    Ok(Self::from_be_bytes_reduced(wide))
  }

  fn square(&self) -> Self {
    Self(monty::square(&self.0))
  }

  fn double(&self) -> Self {
    Self(monty::double(&self.0))
  }

  /// The power to `r - 2`, which leaves no inverse behind in a local and is
  /// timed by the public exponent alone.
  fn invert(&self) -> CtOption<Self> {
    CtOption::new(
      Self(monty::pow_vartime(&self.0, &Self::INVERSE_EXPONENT)),
      !self.is_zero(),
    )
  }

  fn sqrt_ratio(num: &Self, div: &Self) -> (Choice, Self) {
    ff::helpers::sqrt_ratio_generic(num, div)
  }

  fn sqrt(&self) -> CtOption<Self> {
    CtOption::from(self.0.sqrt()).map(Self)
  }
}

/// The `N` big-endian bytes of a scalar, its `ff` representation.
///
/// Scalars may be secret keys or shares. Equality runs in constant time, and
/// `Debug` prints nothing of the bytes.
#[derive(Clone, Copy)]
pub struct ScalarRepr<const N: usize>(pub [u8; N]);

/// `ff` requires `Default`, which core implements for arrays of at most 32
/// bytes.
impl<const N: usize> Default for ScalarRepr<N> {
  fn default() -> Self {
    Self([0; N])
  }
}

impl<const N: usize> AsRef<[u8]> for ScalarRepr<N> {
  fn as_ref(&self) -> &[u8] {
    &self.0
  }
}

impl<const N: usize> AsMut<[u8]> for ScalarRepr<N> {
  fn as_mut(&mut self) -> &mut [u8] {
    &mut self.0
  }
}

impl<const N: usize> Debug for ScalarRepr<N> {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    f.write_str("ScalarRepr(..)")
  }
}

impl<const N: usize> ConstantTimeEq for ScalarRepr<N> {
  fn ct_eq(&self, other: &Self) -> Choice {
    self.0.ct_eq(&other.0)
  }
}

impl<const N: usize> PartialEq for ScalarRepr<N> {
  fn eq(&self, other: &Self) -> bool {
    self.ct_eq(other).into()
  }
}

impl<const N: usize> Eq for ScalarRepr<N> {}

impl<const N: usize> Hash for ScalarRepr<N> {
  fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
    self.0.hash(state);
  }
}

impl<const N: usize> Zeroize for ScalarRepr<N> {
  fn zeroize(&mut self) {
    self.0.zeroize();
  }
}

impl<P: Bls24Params, const L: usize, const N: usize> PrimeField for Fr<P, L, N> {
  type Repr = ScalarRepr<N>;

  const MODULUS: &'static str = match core::str::from_utf8(&Self::ORDER_HEX) {
    Ok(hex) => hex,
    Err(_) => panic!("hex digits are text"),
  };
  const NUM_BITS: u32 = Self::ORDER.bit_width_vartime();
  const CAPACITY: u32 = Self::NUM_BITS - 1;
  const TWO_INV: Self = Self(ConstMontyForm::ONE.div_by_2());
  const MULTIPLICATIVE_GENERATOR: Self = Self(Self::GENERATOR);
  const S: u32 = <Order<P> as ConstPrimeMontyParams<L>>::PRIME_PARAMS.s().get();
  const ROOT_OF_UNITY: Self = Self(Self::ROOT);
  const ROOT_OF_UNITY_INV: Self = Self(Self::ROOT.pow_vartime(&Self::TWO_POWER.wrapping_sub(&Uint::ONE)));
  const DELTA: Self = Self(Self::GENERATOR.pow_vartime(&Self::TWO_POWER));

  /// Reads `N` big-endian bytes, the scalar serialization.
  ///
  /// # References
  ///
  /// - Section 5.2, "Scalar Serialization", draft-irtf-cfrg-pairing-friendly-curves-16 <https://datatracker.ietf.org/doc/draft-irtf-cfrg-pairing-friendly-curves/16/>
  fn from_repr(repr: Self::Repr) -> CtOption<Self> {
    read_be(&repr.0).map(Self)
  }

  fn to_repr(&self) -> Self::Repr {
    let mut repr = ScalarRepr::default();
    write_be(&self.0, &mut repr.0);
    repr
  }

  fn is_odd(&self) -> Choice {
    self.0.retrieve().is_odd().into()
  }
}

impl<P: Bls24Params, const L: usize, const N: usize> ScalarField for Fr<P, L, N> {
  fn from_be_bytes_reduced(bytes: &[u8]) -> Self {
    Self(reduce_be(bytes, N))
  }
}

#[cfg(all(test, feature = "p509"))]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::params::Bls24Params;
  use crate::tests::{be_words, modulus_be, order_be, per_curve, sample_fp, sample_fp4, small, Fnv};
  use crate::tower::{Fp2, Fp4};

  use dash_dev::rng::SeededRng;
  use rand_core::Rng;

  /// Square roots exist exactly for squares, and come with either sign.
  fn assert_square_roots<P: Bls24Params>() {
    for a in sample_fp::<P>(6) {
      let root = a.square().sqrt().unwrap();
      assert!(root == a || root == -a);
      assert!(bool::from((-a.square()).sqrt().is_none()));
    }
    let a = sample_fp::<P>(1)[0];
    for base in [a.square(), -a.square()] {
      let lifted = Fp2::<P>::new(base, P::Fp::ZERO);
      assert_eq!(lifted.sqrt_vartime().unwrap().square(), lifted);
    }
    let b = sample_fp4::<P>(1)[0].c0;
    for base in [b.square(), (Fp2::ONE + Fp2::new(P::Fp::ZERO, P::Fp::ONE)) * b.square()] {
      let lifted = Fp4::<P>::new(base, Fp2::ZERO);
      assert_eq!(lifted.sqrt_vartime().unwrap().square(), lifted);
    }
    assert_eq!(Fp4::<P>::ZERO.sqrt_vartime().unwrap(), Fp4::ZERO);
  }

  per_curve!(square_roots, assert_square_roots);

  /// The derivations of the constants follow their rules at run time. `p` and
  /// `r` follow the family for seeds of either sign, the powers of `1 + u`
  /// follow exponentiation, and `svdw` takes `Z` by RFC 9380, 6.6.1.
  #[rstest::rstest]
  fn derivations() {
    use crate::p509::{Fp as F, Fr, Params, FR_SIZE};
    use crate::tests::wide;

    use crypto_bigint::{U4096, U448, U512};

    const L: usize = U512::LIMBS;
    let three = U4096::from(3u64);
    for seed in [Params::SEED, 0x8000_00ff_f803, 1 << 48, -(1 << 41), 4, -2] {
      let (x0, less) = (U4096::from(seed.unsigned_abs()), U4096::from((seed - 1).unsigned_abs()));
      let x0_4 = x0 * x0 * x0 * x0;
      let r = x0_4 * x0_4 - x0_4 + U4096::ONE;
      let three_p = wide(prime::<L>(seed).to_be_bytes().as_ref()) * three;
      let lifted = if seed < 0 {
        three_p + three * x0
      } else {
        three_p - three * x0
      };
      assert_eq!(wide(order::<L>(seed).to_be_bytes().as_ref()), r, "{seed}");
      assert_eq!(lifted, less * less * r, "{seed}");
    }
    assert_eq!(
      be_bytes::<FR_SIZE, { U448::LIMBS }>(&Fr::ORDER).as_slice(),
      order_be::<Params>()
    );
    let mut below = modulus_be::<Params>();
    *below.last_mut().unwrap() -= 1;
    let hex: String = below.iter().map(|byte| alloc::format!("{byte:02x}")).collect();
    assert_eq!(F::from_be_hex(&hex), -F::ONE);

    let one_plus_u = Fp2::<Params>::new(F::ONE, F::ONE);
    for exp in 0..16 {
      let [c0, c1] = F::pow_of_one_plus_u(&Uint::from_u64(exp));
      assert_eq!(Fp2::new(c0, c1), one_plus_u.pow_vartime(&[exp]), "{exp}");
    }

    let g = |x: F| x.square() * x + F::B;
    let is_square = |x: F| x.sqrt_vartime().is_some();
    for z in (1..=12).flat_map(|z: i64| [z, -z]) {
      let magnitude = small::<Params>(z.unsigned_abs());
      let z_fp = if z < 0 { -magnitude } else { magnitude };
      let (g_z, three_z2) = (g(z_fp), small::<Params>(3) * z_fp.square());
      let c2 = -z_fp * F::ONE_HALF;
      let meets = Option::<F>::from(g_z.double().double().invert())
        .is_some_and(|inverse| is_square(-three_z2 * inverse) && (is_square(g_z) || is_square(g(c2))));
      let map = F::svdw(z);
      assert_eq!(map.is_some(), meets, "{z}");
      if let Some(map) = map {
        assert_eq!((map.z, map.c1, map.c2), (z_fp, g_z, c2), "{z}");
        assert_eq!(map.c3.square(), -g_z * three_z2, "{z}");
        assert!(!bool::from(map.c3.is_odd()), "{z}");
        assert_eq!(map.c4 * three_z2, -g_z.double().double(), "{z}");
      }
    }
  }

  /// `sign_GF_p` and its extension by the highest coefficient that is not zero,
  /// draft-irtf-cfrg-pairing-friendly-curves-16, section 5.1.
  fn assert_signs<P: Bls24Params>() {
    let half = P::Fp::ONE_HALF;
    assert!(bool::from(half.is_larger_than_negative()));
    assert!(!bool::from((half - P::Fp::ONE).is_larger_than_negative()));
    assert!(!bool::from(P::Fp::ZERO.is_larger_than_negative()));
    let (small, large) = (P::Fp::ONE, -P::Fp::ONE);
    for index in 0..4 {
      for (top, larger) in [(small, false), (large, true)] {
        let mut coefficients = [P::Fp::ZERO; 4];
        coefficients[index] = top;
        for lower in &mut coefficients[..index] {
          *lower = if larger { small } else { large };
        }
        let element = Fp4::<P>::from_coefficients(coefficients);
        assert_eq!(bool::from(element.is_larger_than_negative()), larger, "{index}");
      }
    }
    assert!(!bool::from(Fp4::<P>::ZERO.is_larger_than_negative()));
  }

  per_curve!(signs, assert_signs);

  /// Base field elements write as section 5.3 of
  /// draft-irtf-cfrg-pairing-friendly-curves-16 writes coordinates, and read
  /// as section 5.4 reads them. Wide inputs reduce modulo `p`.
  fn assert_base_field_bytes<P: Bls24Params>() {
    let p = modulus_be::<P>();
    let mut below = p.clone();
    *below.last_mut().unwrap() -= 1;
    assert_eq!(P::Fp::from_be_bytes(&below).unwrap(), -P::Fp::ONE);
    assert!(bool::from(P::Fp::from_be_bytes(&p).is_none()));
    assert!(bool::from(P::Fp::from_be_bytes(&p[1..]).is_none()));
    assert!(bool::from(P::Fp::from_be_bytes(&[&p[..], &[0]].concat()).is_none()));
    let mut out = vec![0u8; P::Fp::BYTES];
    (-P::Fp::ONE).write_be_bytes(&mut out);
    assert_eq!(out, below);

    assert!(bool::from(P::Fp::ONE.is_odd()) && !bool::from((-P::Fp::ONE).is_odd()));
    assert_eq!(small::<P>(2) * P::Fp::ONE_HALF, P::Fp::ONE);
  }

  per_curve!(base_field_bytes, assert_base_field_bytes);

  /// The scalar field has the encoding of section 5.2 of
  /// draft-irtf-cfrg-pairing-friendly-curves-16, an inverse and the constants
  /// of `ff`.
  fn assert_scalar_field<P: Bls24Params>() {
    let r = order_be::<P>();
    let mut below = r.clone();
    *below.last_mut().unwrap() -= 1;
    let repr = |bytes: &[u8]| {
      let mut repr = <P::Fr as PrimeField>::Repr::default();
      repr.as_mut().copy_from_slice(bytes);
      repr
    };
    assert_eq!(P::Fr::from_repr(repr(&below)).unwrap(), -P::Fr::ONE);
    assert!(bool::from(P::Fr::from_repr(repr(&r)).is_none()));
    assert_eq!(P::Fr::from_repr(repr(&vec![0; r.len()])).unwrap(), P::Fr::ZERO);
    assert_eq!((-P::Fr::ONE).to_repr().as_ref(), below.as_slice());
    let hex: String = r.iter().map(|byte| alloc::format!("{byte:02x}")).collect();
    let digits = <P::Fr as PrimeField>::MODULUS.strip_prefix("0x").unwrap();
    assert_eq!(digits.trim_start_matches('0'), hex.trim_start_matches('0'));

    let (a, b) = (P::Fr::from(0x1234_5678_9abc), P::Fr::from(0x0fed_cba9));
    assert_eq!(a * a.invert().unwrap(), P::Fr::ONE);
    assert_eq!(a.double(), a + a);
    assert_eq!(a.square().sqrt().unwrap().square(), a.square());
    let (is_square, root) = P::Fr::sqrt_ratio(&a.square(), &b.square());
    assert!(bool::from(is_square));
    assert_eq!(root.square() * b.square(), a.square());
    assert!(bool::from(P::Fr::ZERO.invert().is_none()));
    assert!(bool::from(P::Fr::from(3).is_odd()) && !bool::from(P::Fr::from(4).is_odd()));
    assert_eq!(alloc::format!("{a:?}"), "Fr(..)");
    let mut wiped = a;
    wiped.zeroize();
    assert_eq!(wiped, P::Fr::ZERO);
    let mut rng = SeededRng(9);
    let random = [(); 2].map(|()| P::Fr::try_random(&mut rng).unwrap());
    assert_ne!(random[0], random[1]);
    for scalar in random {
      assert_ne!(scalar.to_repr().as_ref()[..16], [0; 16]);
    }

    let mut c = a;
    c += b;
    c -= &b;
    c *= &b;
    assert_eq!(c, a * b);
    assert_eq!([a, b].iter().sum::<P::Fr>(), a + b);
    assert_eq!([a, b].into_iter().product::<P::Fr>(), a * b);

    assert_eq!(P::Fr::TWO_INV * P::Fr::from(2), P::Fr::ONE);
    assert_eq!(P::Fr::ROOT_OF_UNITY * P::Fr::ROOT_OF_UNITY_INV, P::Fr::ONE);
    let mut root = P::Fr::ROOT_OF_UNITY;
    for _ in 0..P::Fr::S {
      assert_ne!(root, P::Fr::ONE);
      root = root.square();
    }
    assert_eq!(root, P::Fr::ONE);
    assert_eq!(
      P::Fr::DELTA,
      P::Fr::MULTIPLICATIVE_GENERATOR.pow_vartime([1u64 << P::Fr::S])
    );
    assert_eq!(P::Fr::NUM_BITS as usize, 8 * r.len() - r[0].leading_zeros() as usize);
  }

  per_curve!(scalar_field, assert_scalar_field);

  /// The bytes of a scalar print nothing, compare and hash by value and wipe
  /// to zero.
  #[rstest::rstest]
  fn scalar_repr_redacts() {
    let hash = |repr: &ScalarRepr<3>| {
      let mut hasher = Fnv(0xcbf2_9ce4_8422_2325);
      repr.hash(&mut hasher);
      core::hash::Hasher::finish(&hasher)
    };
    let mut repr = ScalarRepr([1, 2, 3]);
    assert_eq!(alloc::format!("{repr:?}"), "ScalarRepr(..)");
    assert_eq!(repr, ScalarRepr([1, 2, 3]));
    assert_ne!(repr, ScalarRepr([1, 2, 4]));
    assert_eq!(hash(&repr), hash(&ScalarRepr([1, 2, 3])));
    assert_ne!(hash(&repr), hash(&ScalarRepr([1, 2, 4])));
    repr.zeroize();
    assert_eq!(repr, ScalarRepr::default());
  }

  /// A root is found exactly for the squares Euler's criterion names, over
  /// elements with and without zero coefficients.
  fn assert_square_roots_follow_euler<P: Bls24Params>() {
    let mut half = vec![0u8; P::Fp::BYTES];
    (P::Fp::ONE_HALF - P::Fp::ONE).write_be_bytes(&mut half);
    let half = be_words(&half);
    for (index, mut a) in sample_fp4::<P>(12).into_iter().enumerate() {
      match index % 4 {
        1 => a.c1 = Fp2::ZERO,
        2 => a.c0 = Fp2::ZERO,
        3 => a.c1.c1 = P::Fp::ZERO,
        _ => {}
      }
      // The power to `(p^4 - 1) / 2`, whose factor `(p + 1) (p^2 + 1)` is a
      // pair of Frobenius maps.
      let power = a.pow_vartime(&half);
      let power = power.frobenius_at(0) * power;
      let power = power.frobenius_at(0).frobenius_at(0) * power;
      let root = a.sqrt_vartime();
      assert_eq!(root.is_some(), power == Fp4::ONE, "{a:?}");
      assert!(root.is_none_or(|root| root.square() == a), "{a:?}");
    }
  }

  per_curve!(square_roots_follow_euler, assert_square_roots_follow_euler);

  /// Wide inputs of every length reduce to the weight of their bytes, in the
  /// base field and in the scalar field.
  fn assert_wide_bytes_reduce<P: Bls24Params>() {
    let mut rng = SeededRng(2);
    for len in 0..=3 * P::Fp::BYTES {
      let mut random = vec![0u8; len];
      rng.fill_bytes(&mut random);
      for bytes in [random, vec![0xff; len]] {
        let in_fp = |sum, byte: &u8| sum * small::<P>(256) + small::<P>(u64::from(*byte));
        let weight = bytes.iter().fold(P::Fp::ZERO, in_fp);
        assert_eq!(P::Fp::from_be_bytes_reduced(&bytes), weight, "{len}");
        let in_fr = |sum, byte: &u8| sum * P::Fr::from(256) + P::Fr::from(u64::from(*byte));
        let weight = bytes.iter().fold(P::Fr::ZERO, in_fr);
        assert_eq!(P::Fr::from_be_bytes_reduced(&bytes), weight, "{len}");
      }
    }
  }

  per_curve!(wide_bytes_reduce, assert_wide_bytes_reduce);

  /// Bytes that leave a modulus in their last few places read exactly when
  /// they are below the modulus, and write back as read.
  fn assert_bytes_near_the_moduli<P: Bls24Params>() {
    let mut rng = SeededRng(3);
    let mut check = |modulus: &[u8], rewrite: &dyn Fn(&[u8]) -> Option<Vec<u8>>| {
      for _ in 0..64 {
        let mut bytes = modulus.to_vec();
        let kept = bytes.len() - 1 - rng.next_u64() as usize % 8;
        rng.fill_bytes(&mut bytes[kept..]);
        let below = (bytes.as_slice() < modulus).then(|| bytes.clone());
        assert_eq!(rewrite(&bytes), below, "{bytes:x?}");
      }
    };
    check(&modulus_be::<P>(), &|bytes| {
      let mut out = bytes.to_vec();
      Option::<P::Fp>::from(P::Fp::from_be_bytes(bytes)).map(|element| {
        element.write_be_bytes(&mut out);
        out
      })
    });
    check(&order_be::<P>(), &|bytes| {
      let mut repr = <P::Fr as PrimeField>::Repr::default();
      repr.as_mut().copy_from_slice(bytes);
      Option::<P::Fr>::from(P::Fr::from_repr(repr)).map(|scalar| scalar.to_repr().as_ref().to_vec())
    });
  }

  per_curve!(bytes_near_the_moduli, assert_bytes_near_the_moduli);
}
