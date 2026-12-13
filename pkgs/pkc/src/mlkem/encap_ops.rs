//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! ML-KEM-768 encapsulation key.

use super::capsule::{MlKemCapsule, MlKemShared};
use super::encap_bytes::{MlKemEkBytes, MLKEM_EK_LEN};
use super::error::MlKemError;

#[cfg(feature = "codec")]
use dash_types::type_id::Unencodable;
use dash_types::{qtypestr, type_cvrt};
use hex_conservative::DisplayHex;
use ml_kem::array::Array;
use ml_kem::{Encapsulate, EncapsulationKey, KeyExport, MlKem768};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use core::fmt::{Debug, Formatter, Result as FmtResult};
use core::hash::{Hash, Hasher};

/// An ML-KEM-768 encapsulation key.
#[derive(Clone)]
#[cfg_attr(feature = "codec", derive(Unencodable))]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(into = "MlKemEkBytes", try_from = "MlKemEkBytes"))]
pub struct MlKemEncapKey(EncapsulationKey<MlKem768>);

impl MlKemEncapKey {
  pub(super) fn from_inner(inner: EncapsulationKey<MlKem768>) -> Self {
    Self(inner)
  }

  /// Parses a key from its encoding.
  ///
  /// # Errors
  ///
  /// Returns `InvalidEncapKey` when a coefficient reaches the modulus.
  pub fn from_bytes(bytes: &[u8; MLKEM_EK_LEN]) -> Result<Self, MlKemError> {
    EncapsulationKey::new(&Array::from(*bytes))
      .map(Self)
      .map_err(|_| MlKemError::InvalidEncapKey)
  }

  /// Emits the encoding.
  pub fn to_bytes(&self) -> [u8; MLKEM_EK_LEN] {
    self.0.to_bytes().0
  }

  /// Encapsulates a fresh shared secret to this key.
  pub fn encapsulate(&self, rng: &mut impl CryptoRng) -> (MlKemShared, MlKemCapsule) {
    let (capsule, shared) = self.0.encapsulate_with_rng(rng);
    let shared = Zeroizing::new(shared);
    (MlKemShared::from_bytes(shared.0), MlKemCapsule::from_bytes(capsule.0))
  }
}

impl Debug for MlKemEncapKey {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    qtypestr(f, core::any::type_name::<Self>())?;
    write!(f, "({})", self.to_bytes().as_hex())
  }
}

impl Eq for MlKemEncapKey {}

impl Hash for MlKemEncapKey {
  fn hash<H: Hasher>(&self, state: &mut H) {
    self.to_bytes().hash(state);
  }
}

impl PartialEq for MlKemEncapKey {
  fn eq(&self, other: &Self) -> bool {
    self.0 == other.0
  }
}

type_cvrt!(From<MlKemEncapKey> for MlKemEkBytes, |ek| {
  Self::from_bytes(ek.to_bytes())
});

type_cvrt!(TryFrom<MlKemEkBytes> for MlKemEncapKey, MlKemError, |bytes| {
  Self::from_bytes(bytes.as_bytes())
});

type_cvrt!(From<MlKemEncapKey> for EncapsulationKey<MlKem768>, |ek| {
  ek.0.clone()
});

type_cvrt!(From<EncapsulationKey<MlKem768>> for MlKemEncapKey, |inner| {
  Self(inner.clone())
});

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::prelude::*;
  use crate::tests::mlkem::*;

  #[cfg(feature = "serde")]
  use dash_dev::assert_json_rt;
  use dash_dev::rng::ReplayRng;
  use dash_dev::{vec_from_hex, WycheExpected};
  use rstest::rstest;
  use serde::Deserialize;

  #[derive(Deserialize)]
  struct EncapCase {
    #[serde(rename = "tcId")]
    tc_id: u32,
    ek: String,
    m: String,
    c: String,
    #[serde(rename = "K")]
    k: String,
    result: WycheExpected,
  }

  /// The invalid cases carry a key of the wrong length, or a coefficient at
  /// or past the modulus. Each vector's `m` is replayed as the randomness.
  #[rstest]
  fn wycheproof_encapsulate() {
    for case in wycheproof_cases::<EncapCase>("mlkem_768_encaps") {
      let ek = <[u8; MLKEM_EK_LEN]>::try_from(vec_from_hex(&case.ek).as_slice())
        .ok()
        .and_then(|bytes| MlKemEncapKey::from_bytes(&bytes).ok());
      let Some(ek) = ek else {
        assert_eq!(case.result, WycheExpected::Invalid, "tcId {}", case.tc_id);
        continue;
      };
      assert_ne!(case.result, WycheExpected::Invalid, "tcId {}", case.tc_id);
      let (shared, capsule) = ek.encapsulate(&mut ReplayRng(&vec_from_hex(&case.m)));
      assert_eq!(
        capsule.to_bytes().as_slice(),
        vec_from_hex(&case.c),
        "tcId {}",
        case.tc_id
      );
      assert_eq!(
        shared.as_bytes().as_slice(),
        vec_from_hex(&case.k),
        "tcId {}",
        case.tc_id
      );
    }
  }

  #[rstest]
  fn encap_key_round_trips(alice_ek: MlKemEncapKey) {
    assert_eq!(MlKemEncapKey::from_bytes(&alice_ek.to_bytes()).unwrap(), alice_ek);
    assert_eq!(
      MlKemEncapKey::try_from(MlKemEkBytes::from(alice_ek.clone())).unwrap(),
      alice_ek
    );

    #[cfg(feature = "serde")]
    assert_json_rt(&alice_ek);
  }

  #[rstest]
  fn backend_roundtrip(alice_ek: MlKemEncapKey) {
    let inner = EncapsulationKey::from(&alice_ek);
    assert_eq!(inner.to_bytes().as_slice(), alice_ek.to_bytes());
    assert_eq!(MlKemEncapKey::from(inner), alice_ek);
  }
}
