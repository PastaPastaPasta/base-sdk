//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Deterministic random number generators for tests.

use rand_core::{TryCryptoRng, TryRng};

use core::convert::Infallible;

/// Fills every byte with a fixed constant, for tests that pin a value
/// derived from randomness.
///
/// References
///
/// - "Random Number" <https://xkcd.com/221/>
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Xkcd221;

impl TryRng for Xkcd221 {
  type Error = Infallible;

  fn try_next_u32(&mut self) -> Result<u32, Infallible> {
    Ok(u32::from_le_bytes([4; 4]))
  }

  fn try_next_u64(&mut self) -> Result<u64, Infallible> {
    Ok(u64::from_le_bytes([4; 8]))
  }

  fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
    dst.fill(4);
    Ok(())
  }
}

impl TryCryptoRng for Xkcd221 {}

/// A SplitMix64 stream from a seed, for property tests that need varied
/// draws which reproduce from run to run.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct SeededRng(pub u64);

impl TryRng for SeededRng {
  type Error = Infallible;

  fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
    self.try_next_u64().map(|value| value as u32)
  }

  fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
    self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = self.0;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    Ok(z ^ (z >> 31))
  }

  fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
    for chunk in dst.chunks_mut(8) {
      let word = self.try_next_u64()?.to_le_bytes();
      chunk.copy_from_slice(&word[..chunk.len()]);
    }
    Ok(())
  }
}

impl TryCryptoRng for SeededRng {}

/// Hands out fixed bytes as randomness, so encapsulation reproduces a
/// vector. Drawing past the end is a test bug and panics.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct ReplayRng<'a>(pub &'a [u8]);

impl TryRng for ReplayRng<'_> {
  type Error = Infallible;

  fn try_next_u32(&mut self) -> Result<u32, Infallible> {
    let mut bytes = [0u8; 4];
    self.try_fill_bytes(&mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
  }

  fn try_next_u64(&mut self) -> Result<u64, Infallible> {
    let mut bytes = [0u8; 8];
    self.try_fill_bytes(&mut bytes)?;
    Ok(u64::from_le_bytes(bytes))
  }

  fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
    assert!(dst.len() <= self.0.len(), "replayed randomness ran out");
    let (head, rest) = self.0.split_at(dst.len());
    dst.copy_from_slice(head);
    self.0 = rest;
    Ok(())
  }
}

impl TryCryptoRng for ReplayRng<'_> {}

/// Fills zeros on the first `fill_bytes`, then draws from the inner RNG. It
/// tests that sampling draws again after a zero.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct ZeroOnce<R>(bool, R);

impl<R> ZeroOnce<R> {
  /// Wraps `inner`, whose stream follows the first fill of zeros.
  pub fn new(inner: R) -> Self {
    Self(false, inner)
  }
}

impl<R: TryRng<Error = Infallible>> TryRng for ZeroOnce<R> {
  type Error = Infallible;

  fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
    self.1.try_next_u32()
  }

  fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
    self.1.try_next_u64()
  }

  fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
    if core::mem::replace(&mut self.0, true) {
      self.1.try_fill_bytes(dst)
    } else {
      dst.fill(0);
      Ok(())
    }
  }
}

impl<R: TryCryptoRng<Error = Infallible>> TryCryptoRng for ZeroOnce<R> {}
