//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Montgomery arithmetic of the prime fields.

use crypto_bigint::modular::{ConstMontyForm, ConstMontyParams};
use crypto_bigint::Uint;

pub(crate) fn add<M: ConstMontyParams<L>, const L: usize>(
  a: &ConstMontyForm<M, L>,
  b: &ConstMontyForm<M, L>,
) -> ConstMontyForm<M, L> {
  a.add(b)
}

pub(crate) fn sub<M: ConstMontyParams<L>, const L: usize>(
  a: &ConstMontyForm<M, L>,
  b: &ConstMontyForm<M, L>,
) -> ConstMontyForm<M, L> {
  a.sub(b)
}

pub(crate) fn neg<M: ConstMontyParams<L>, const L: usize>(a: &ConstMontyForm<M, L>) -> ConstMontyForm<M, L> {
  a.neg()
}

pub(crate) fn double<M: ConstMontyParams<L>, const L: usize>(a: &ConstMontyForm<M, L>) -> ConstMontyForm<M, L> {
  a.double()
}

pub(crate) fn mul<M: ConstMontyParams<L>, const L: usize>(
  a: &ConstMontyForm<M, L>,
  b: &ConstMontyForm<M, L>,
) -> ConstMontyForm<M, L> {
  a.mul(b)
}

pub(crate) fn square<M: ConstMontyParams<L>, const L: usize>(a: &ConstMontyForm<M, L>) -> ConstMontyForm<M, L> {
  a.square()
}

/// Pairs that one sum of both signs holds.
const PAIRS: usize = 8;

/// Returns the sum of the products of the `plus` pairs, less the products of
/// the `minus` pairs. A product of a `minus` pair goes in by the negative of
/// its first factor, and sums past [`PAIRS`] reduce once per sign.
pub(crate) fn sum_of_products<M: ConstMontyParams<L>, const L: usize, const N: usize, const Q: usize>(
  plus: &[(ConstMontyForm<M, L>, ConstMontyForm<M, L>); N],
  minus: &[(ConstMontyForm<M, L>, ConstMontyForm<M, L>); Q],
) -> ConstMontyForm<M, L> {
  if Q == 0 {
    ConstMontyForm::lincomb(plus)
  } else if N + Q <= PAIRS {
    let mut pairs = [(ConstMontyForm::ZERO, ConstMontyForm::ZERO); PAIRS];
    pairs[..N].copy_from_slice(plus);
    for (pair, (a, b)) in pairs[N..].iter_mut().zip(minus) {
      *pair = (a.neg(), *b);
    }
    ConstMontyForm::lincomb(&pairs[..N + Q])
  } else {
    ConstMontyForm::lincomb(plus).sub(&ConstMontyForm::lincomb(minus))
  }
}

/// Returns `base^exponent`, in time that varies with the exponent alone.
pub(crate) fn pow_vartime<M: ConstMontyParams<L>, const L: usize>(
  base: &ConstMontyForm<M, L>,
  exponent: &Uint<L>,
) -> ConstMontyForm<M, L> {
  base.pow_vartime(exponent)
}
