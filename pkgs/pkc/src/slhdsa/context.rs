//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! SLH-DSA context string.

use super::error::SlhDsaError;

#[cfg(feature = "codec")]
use dash_types::type_id::Unencodable;

/// Longest context string a signature binds, the largest length one byte holds.
pub const SLHDSA_CTX_MAX_LEN: usize = u8::MAX as usize;

/// An SLH-DSA context string, which separates signatures by domain.
///
/// The default is the empty context.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "codec", derive(Unencodable))]
pub struct SlhDsaCtxStr<'a> {
  ctx: &'a [u8],
  // The byte that prefixes the context in the signed message.
  len: u8,
}

impl<'a> SlhDsaCtxStr<'a> {
  /// Wraps a context string.
  ///
  /// # Errors
  ///
  /// Returns `InvalidContext` when `ctx` is longer than `SLHDSA_CTX_MAX_LEN`.
  pub fn from_bytes(ctx: &'a [u8]) -> Result<Self, SlhDsaError> {
    let len = u8::try_from(ctx.len()).map_err(|_| SlhDsaError::InvalidContext)?;
    Ok(Self { ctx, len })
  }

  /// Borrows the context string.
  pub const fn as_bytes(&self) -> &'a [u8] {
    self.ctx
  }

  /// The length of the context string.
  #[cfg(feature = "slhdsa")]
  pub(super) const fn len_byte(&self) -> u8 {
    self.len
  }
}

impl<'a> TryFrom<&'a [u8]> for SlhDsaCtxStr<'a> {
  type Error = SlhDsaError;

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
    let ctx = [0u8; SLHDSA_CTX_MAX_LEN + 1];

    assert_eq!(SlhDsaCtxStr::from_bytes(&ctx), Err(SlhDsaError::InvalidContext));
    assert!(SlhDsaCtxStr::from_bytes(&ctx[1..]).is_ok());
  }
}
