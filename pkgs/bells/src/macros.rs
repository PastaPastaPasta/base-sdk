//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Macros that implement operators and traits on the fields and groups.

/// Implements the operators and constant-time traits of a field element that
/// wraps a Montgomery form.
macro_rules! impl_monty_ops {
  ([$($gen:tt)*] $ty:ty) => {
    $crate::macros::impl_monty_ops!(@binary [$($gen)*] $ty: Add add);
    $crate::macros::impl_monty_ops!(@binary [$($gen)*] $ty: Sub sub);
    $crate::macros::impl_monty_ops!(@binary [$($gen)*] $ty: Mul mul);

    impl<$($gen)*> ::core::ops::Neg for $ty {
      type Output = Self;

      fn neg(self) -> Self {
        Self(self.0.neg())
      }
    }

    impl<$($gen)*> ConditionallySelectable for $ty {
      fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self(ConditionallySelectable::conditional_select(&a.0, &b.0, choice))
      }
    }

    impl<$($gen)*> ConstantTimeEq for $ty {
      fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
      }
    }
  };
  (@binary [$($gen:tt)*] $ty:ty: $op:ident $method:ident) => {
    impl<$($gen)*> ::core::ops::$op for $ty {
      type Output = Self;

      fn $method(self, rhs: Self) -> Self {
        Self(self.0.$method(&rhs.0))
      }
    }
  };
}

pub(crate) use impl_monty_ops;
