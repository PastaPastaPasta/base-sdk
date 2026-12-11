//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Error type for BLS24 operations.

/// Errors produced by BLS24 operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum Error {
  /// a coordinate is not below the base field prime
  #[error("coordinate not below the field prime")]
  CoordinateNotBelowModulus,
  /// the point at infinity has a coordinate bit set
  #[error("point at infinity with a coordinate bit set")]
  InfinityNotZero,
  /// the metadata bits are a combination no encoding has
  #[error("invalid metadata bits")]
  InvalidMetadata,
  /// a secret key is zero or not below the group order
  #[error("secret key zero or not below the group order")]
  InvalidSecretKey,
  /// input keying material is shorter than 32 bytes
  #[error("input keying material shorter than 32 bytes")]
  KeyMaterialTooShort,
  /// the compression bit is clear
  #[error("compression bit clear")]
  NotCompressed,
  /// the point is outside the group of prime order
  #[error("point outside the group of prime order")]
  NotInSubgroup,
  /// no point of the curve has the abscissa
  #[error("abscissa of no curve point")]
  NotOnCurve,
}
