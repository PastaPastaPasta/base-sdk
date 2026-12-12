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

/// Returns the sum of the products of the `pairs`.
pub(crate) fn sum_of_products<M: ConstMontyParams<L>, const L: usize, const N: usize>(
  pairs: &[(ConstMontyForm<M, L>, ConstMontyForm<M, L>); N],
) -> ConstMontyForm<M, L> {
  ConstMontyForm::lincomb(pairs)
}

/// Returns `base^exponent`, in time that varies with the exponent alone.
pub(crate) fn pow_vartime<M: ConstMontyParams<L>, const L: usize>(
  base: &ConstMontyForm<M, L>,
  exponent: &Uint<L>,
) -> ConstMontyForm<M, L> {
  base.pow_vartime(exponent)
}
