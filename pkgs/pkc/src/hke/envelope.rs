//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! HKE envelope, a capsule and the ciphertext sealed under it.

use super::capsule::{HkeCapsule, HKE_CAPSULE_LEN};
use super::error::HkeError;
use crate::prelude::*;

#[cfg(feature = "codec")]
use dash_types::type_id::Unencodable;

/// AES-256-GCM tag length.
pub const HKE_TAG_LEN: usize = 16;

/// Longest ciphertext AES-256-GCM opens, tag included.
pub(super) const CT_MAX_LEN: u64 = (1 << 36) - 32 + HKE_TAG_LEN as u64;

/// An HKE capsule and the AES-256-GCM ciphertext, tag included, that a
/// key derived from it seals.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "codec", derive(Unencodable))]
pub struct HkeEnvelope {
  capsule: HkeCapsule,
  ciphertext: Vec<u8>,
}

impl HkeEnvelope {
  /// Pairs a capsule with a ciphertext, tag included.
  ///
  /// # Errors
  ///
  /// Returns `InvalidEnvelope` when the ciphertext is shorter than a tag, or
  /// longer than AES-256-GCM can open.
  pub fn new(capsule: HkeCapsule, ciphertext: Vec<u8>) -> Result<Self, HkeError> {
    if !fits_ct_len(ciphertext.len()) {
      return Err(HkeError::InvalidEnvelope);
    }
    Ok(Self { capsule, ciphertext })
  }

  /// The capsule.
  pub fn capsule(&self) -> &HkeCapsule {
    &self.capsule
  }

  /// The ciphertext, its tag last.
  pub fn ciphertext(&self) -> &[u8] {
    &self.ciphertext
  }

  /// Emits the capsule followed by the ciphertext.
  pub fn to_bytes(&self) -> Vec<u8> {
    let mut out = Vec::with_capacity(HKE_CAPSULE_LEN + self.ciphertext.len());
    out.extend_from_slice(self.capsule.as_bytes()); // nosemgrep: codec-no-raw-extend
    out.extend_from_slice(&self.ciphertext); // nosemgrep: codec-no-raw-extend
    out
  }

  /// Splits bytes into a capsule and a ciphertext.
  ///
  /// # Errors
  ///
  /// Returns `InvalidEnvelope` when the bytes are shorter than a capsule and
  /// a tag, or longer than AES-256-GCM can open.
  pub fn from_bytes(bytes: &[u8]) -> Result<Self, HkeError> {
    if !bytes.len().checked_sub(HKE_CAPSULE_LEN).is_some_and(fits_ct_len) {
      return Err(HkeError::InvalidEnvelope);
    }
    let (capsule, ciphertext) = bytes.split_at(HKE_CAPSULE_LEN);
    let capsule = HkeCapsule::try_from(capsule).map_err(|_| HkeError::InvalidEnvelope)?;
    Self::new(capsule, ciphertext.to_vec())
  }
}

/// Whether a ciphertext of `len` bytes holds a tag and fits AES-256-GCM.
fn fits_ct_len(len: usize) -> bool {
  u64::try_from(len).is_ok_and(|len| (HKE_TAG_LEN as u64..=CT_MAX_LEN).contains(&len))
}

#[cfg(feature = "serde")]
mod serde_impl {
  use super::HkeEnvelope;
  use crate::prelude::*;

  use dash_types::serialize::hex as serde_hex;
  use serde::de::Error as DeError;
  use serde::{Deserialize, Deserializer, Serialize, Serializer};

  /// Serializes as the hex of the capsule followed by the ciphertext.
  impl Serialize for HkeEnvelope {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
      serde_hex::serialize(&self.to_bytes(), serializer)
    }
  }

  impl<'de> Deserialize<'de> for HkeEnvelope {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
      let bytes: Vec<u8> = serde_hex::deserialize(deserializer)?;
      Self::from_bytes(&bytes).map_err(DeError::custom)
    }
  }
}
