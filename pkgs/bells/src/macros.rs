//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Macros that implement operators and traits on the fields and groups.

/// Implements the coefficient-wise operators and constant-time traits of a
/// struct of field elements.
macro_rules! impl_coefficient_ops {
  ([$($gen:tt)*] $ty:ty { $($c:ident),+ }) => {
    impl<$($gen)*> ::core::ops::Add for $ty {
      type Output = Self;

      fn add(self, rhs: Self) -> Self {
        Self { $($c: self.$c + rhs.$c),+ }
      }
    }

    impl<$($gen)*> ::core::ops::Sub for $ty {
      type Output = Self;

      fn sub(self, rhs: Self) -> Self {
        Self { $($c: self.$c - rhs.$c),+ }
      }
    }

    impl<$($gen)*> ::core::ops::Neg for $ty {
      type Output = Self;

      fn neg(self) -> Self {
        Self { $($c: -self.$c),+ }
      }
    }

    impl<$($gen)*> ConstantTimeEq for $ty {
      fn ct_eq(&self, other: &Self) -> Choice {
        $(self.$c.ct_eq(&other.$c))&+
      }
    }

    $crate::macros::impl_coefficient_ops!(@select [$($gen)*] $ty { $($c),+ });
  };
  (@select [$($gen:tt)*] $ty:ty { $($c:ident),+ }) => {
    impl<$($gen)*> ConditionallySelectable for $ty {
      fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self { $($c: ConditionallySelectable::conditional_select(&a.$c, &b.$c, choice)),+ }
      }
    }
  };
}

pub(crate) use impl_coefficient_ops;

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
        Self($crate::monty::neg(&self.0))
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
        Self($crate::monty::$method(&self.0, &rhs.0))
      }
    }
  };
}

pub(crate) use impl_monty_ops;

/// Implements `CurveOps` and the `PointOps` of G1 and G2 for the curve
/// `$params` by the generic operations.
macro_rules! impl_curve_ops {
  ($params:ty) => {
    $crate::macros::impl_curve_ops!(@points $params, $crate::group::G1Curve<$params>);
    $crate::macros::impl_curve_ops!(@points $params, $crate::group::G2Curve<$params>);

    impl $crate::params::CurveOps for $params {
      fn hash_to_g1(message: &[u8], dst: &[u8]) -> $crate::group::G1<Self> {
        $crate::h2c::hash_to_g1(message, dst)
      }

      fn pairing_product_is_one(pairs: &[($crate::group::G1<Self>, $crate::group::G2<Self>)]) -> bool {
        $crate::pairing::pairing_product_is_one(pairs)
      }
    }
  };
  (@points $params:ty, $curve:ty) => {
    impl $crate::curve::PointOps<$curve> for $params {
      fn add(
        lhs: &$crate::curve::Projective<$curve>,
        rhs: &$crate::curve::Projective<$curve>,
      ) -> $crate::curve::Projective<$curve> {
        lhs.add(rhs)
      }

      fn double(point: &$crate::curve::Projective<$curve>) -> $crate::curve::Projective<$curve> {
        point.double()
      }

      fn times(
        point: &$crate::curve::Projective<$curve>,
        scalar: &<$curve as $crate::curve::CurveSpec>::Scalar,
      ) -> $crate::curve::Projective<$curve> {
        point.mul_ct(scalar)
      }

      fn decode(
        bytes: &<$curve as $crate::curve::CurveSpec>::Repr,
      ) -> Result<$crate::curve::Projective<$curve>, $crate::error::Error> {
        $crate::encoding::decode(bytes.as_ref())
      }

      fn encode(point: &$crate::curve::Projective<$curve>) -> <$curve as $crate::curve::CurveSpec>::Repr {
        let mut repr = <$curve as $crate::curve::CurveSpec>::Repr::default();
        $crate::encoding::encode(point, repr.as_mut());
        repr
      }
    }
  };
}

pub(crate) use impl_curve_ops;
