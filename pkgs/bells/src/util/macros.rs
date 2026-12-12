//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Operator macros shared by the groups and fields of any BLS curve.

/// Implements the reference and assigning forms of each by-value operator.
///
/// Generic parameters go in optional leading brackets.
#[doc(hidden)]
#[macro_export]
macro_rules! __impl_ref_ops {
  (@one [$($gen:tt)*] $ty:ty: $op:ident $method:ident $op_assign:ident $method_assign:ident) => {
    impl<'a, $($gen)*> ::core::ops::$op<&'a Self> for $ty {
      type Output = Self;

      fn $method(self, rhs: &'a Self) -> Self::Output {
        ::core::ops::$op::$method(self, *rhs)
      }
    }

    impl<$($gen)*> ::core::ops::$op_assign for $ty {
      fn $method_assign(&mut self, rhs: Self) {
        *self = ::core::ops::$op::$method(*self, rhs);
      }
    }

    impl<'a, $($gen)*> ::core::ops::$op_assign<&'a Self> for $ty {
      fn $method_assign(&mut self, rhs: &'a Self) {
        *self = ::core::ops::$op::$method(*self, *rhs);
      }
    }
  };
  ($name:ident: $($rest:tt)*) => {
    $crate::util::impl_ref_ops!([] $name: $($rest)*);
  };
  ($gen:tt $ty:ty: $($op:ident $method:ident $op_assign:ident $method_assign:ident),+ $(,)?) => {
    $($crate::util::impl_ref_ops!(@one $gen $ty: $op $method $op_assign $method_assign);)+
  };
}

/// Implements each iterator fold trait, by value and by reference, from an
/// operator and the value the fold starts at.
///
/// Generic parameters go in optional leading brackets.
#[doc(hidden)]
#[macro_export]
macro_rules! __impl_folds {
  (@one [$($gen:tt)*] $ty:ty: $fold:ident $method:ident $op:ident $op_method:ident $init:expr) => {
    impl<'a, $($gen)*> ::core::iter::$fold<&'a Self> for $ty {
      fn $method<I: ::core::iter::Iterator<Item = &'a Self>>(iter: I) -> Self {
        iter.fold($init, |acc, x| ::core::ops::$op::$op_method(acc, x))
      }
    }

    impl<$($gen)*> ::core::iter::$fold for $ty {
      fn $method<I: ::core::iter::Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold($init, |acc, x| ::core::ops::$op::$op_method(acc, x))
      }
    }
  };
  ($name:ident: $($rest:tt)*) => {
    $crate::util::impl_folds!([] $name: $($rest)*);
  };
  ($gen:tt $ty:ty: $($fold:ident $method:ident $op:ident $op_method:ident $init:expr),+ $(,)?) => {
    $($crate::util::impl_folds!(@one $gen $ty: $fold $method $op $op_method $init);)+
  };
}

/// Implements the reference, assigning, subtracting and summing operators of
/// a group from its by-value `Add` and `Neg`.
///
/// Generic parameters go in optional leading brackets. A sum starts at the
/// trailing identity expression, `Group::identity()` when omitted.
#[doc(hidden)]
#[macro_export]
macro_rules! __impl_group_ops {
  ($name:ident) => {
    $crate::util::impl_group_ops!([] $name);
  };
  ([$($gen:tt)*] $ty:ty) => {
    $crate::util::impl_group_ops!([$($gen)*] $ty, <Self as $crate::__private::group::Group>::identity());
  };
  ([$($gen:tt)*] $ty:ty, $identity:expr) => {
    impl<$($gen)*> ::core::ops::Sub for $ty {
      type Output = Self;

      fn sub(self, rhs: Self) -> Self::Output {
        self + -rhs
      }
    }

    $crate::util::impl_ref_ops!([$($gen)*] $ty: Add add AddAssign add_assign, Sub sub SubAssign sub_assign);
    $crate::util::impl_folds!([$($gen)*] $ty: Sum sum Add add $identity);
  };
}
