//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! ML-DSA context string.

use super::error::MlDsaError;

#[cfg(feature = "codec")]
use dash_types::type_id::Unencodable;

/// Longest context string a signature binds.
pub const MLDSA_CTX_MAX_LEN: usize = 255;

/// An ML-DSA context string, which separates signatures by domain.
///
/// The default is the empty context.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "codec", derive(Unencodable))]
pub struct MlDsaCtxStr<'a>(&'a [u8]);

impl<'a> MlDsaCtxStr<'a> {
  /// Wraps a context string.
  ///
  /// # Errors
  ///
  /// Returns `InvalidContext` when `ctx` is longer than `MLDSA_CTX_MAX_LEN`.
  pub const fn from_bytes(ctx: &'a [u8]) -> Result<Self, MlDsaError> {
    if ctx.len() > MLDSA_CTX_MAX_LEN {
      return Err(MlDsaError::InvalidContext);
    }
    Ok(Self(ctx))
  }

  /// Borrows the context string.
  pub const fn as_bytes(&self) -> &'a [u8] {
    self.0
  }
}

impl<'a> TryFrom<&'a [u8]> for MlDsaCtxStr<'a> {
  type Error = MlDsaError;

  fn try_from(ctx: &'a [u8]) -> Result<Self, Self::Error> {
    Self::from_bytes(ctx)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  use rstest::rstest;

  #[rstest]
  fn overlong_context_is_refused() {
    let ctx = [0u8; MLDSA_CTX_MAX_LEN + 1];

    assert_eq!(MlDsaCtxStr::from_bytes(&ctx), Err(MlDsaError::InvalidContext));
    assert!(MlDsaCtxStr::from_bytes(&ctx[1..]).is_ok());
  }
}
