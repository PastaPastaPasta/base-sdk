//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! A fixed-size byte encoding of a point.

/// `N` bytes holding an encoding, usable as a `group` representation.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Repr<const N: usize>(pub [u8; N]);

/// `group` requires `Default`, which core implements for arrays of at most 32
/// bytes.
impl<const N: usize> Default for Repr<N> {
  fn default() -> Self {
    Self([0; N])
  }
}

impl<const N: usize> AsRef<[u8]> for Repr<N> {
  fn as_ref(&self) -> &[u8] {
    &self.0
  }
}

impl<const N: usize> AsMut<[u8]> for Repr<N> {
  fn as_mut(&mut self) -> &mut [u8] {
    &mut self.0
  }
}

impl<const N: usize> From<[u8; N]> for Repr<N> {
  fn from(bytes: [u8; N]) -> Self {
    Self(bytes)
  }
}

impl<const N: usize> From<Repr<N>> for [u8; N] {
  fn from(repr: Repr<N>) -> Self {
    repr.0
  }
}
