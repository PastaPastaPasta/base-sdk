//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! HKE encapsulation key.

use super::capsule::{HkeCapsule, HkeShared};
use super::elip::Hke;
use super::encap_bytes::{HkeEkBytes, HKE_EK_LEN};
use super::error::HkeError;
use crate::ecdsa::EcdsaPublicKey;
use crate::mlkem::MlKemEncapKey;

use dash_types::type_cvrt;
#[cfg(feature = "codec")]
use dash_types::type_id::Unencodable;
use rand_core::CryptoRng;

use core::hash::{Hash, Hasher};

/// An HKE encapsulation key, an ML-KEM-768 key `ek` and a point `B`.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "codec", derive(Unencodable))]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(into = "HkeEkBytes", try_from = "HkeEkBytes"))]
pub struct HkeEncapKey {
  pub(super) ek_pq: MlKemEncapKey,
  pub(super) ek_t: EcdsaPublicKey,
}

impl HkeEncapKey {
  pub(super) fn from_parts(ek_pq: MlKemEncapKey, ek_t: EcdsaPublicKey) -> Self {
    Self { ek_pq, ek_t }
  }

  /// Parses `ek || B` from its 1217-byte encoding.
  ///
  /// # Errors
  ///
  /// Returns `InvalidEncapKey` when a coefficient of `ek` is not below the
  /// modulus, or `B` is not a compressed point.
  pub fn from_bytes(bytes: &[u8; HKE_EK_LEN]) -> Result<Self, HkeError> {
    let (ek_pq, ek_t) = Hke::decode_ek(bytes).ok_or(HkeError::InvalidEncapKey)?;
    Ok(Self { ek_pq, ek_t })
  }

  /// Emits the 1217-byte encoding, `ek || B`.
  pub fn to_bytes(&self) -> [u8; HKE_EK_LEN] {
    let mut out = [0u8; HKE_EK_LEN];
    out.copy_from_slice(&Hke::encode_ek(&self.ek_pq, &self.ek_t));
    out
  }

  /// Encapsulates a fresh shared secret to this key.
  pub fn encapsulate(&self, rng: &mut impl CryptoRng) -> (HkeShared, HkeCapsule) {
    let (shared, capsule) = Hke::encapsulate(&self.ek_pq, &self.ek_t, rng);
    (HkeShared::from_bytes(*shared), capsule_from(&capsule))
  }

  /// Encapsulates with the scalar `e` and the ML-KEM randomness `m`
  /// given, as `EncapsDerand`, or `None` unless `1 <= e < n`.
  #[cfg(test)]
  pub(crate) fn encapsulate_derand(&self, e: &[u8; 32], m: &[u8; 32]) -> Option<(HkeShared, HkeCapsule)> {
    use super::elip::MlKem768;
    use super::ug::UgKem;
    use crate::ecdsa::{Compression, EcdsaSecretKey};

    use dash_dev::rng::ReplayRng;

    let sk_e = EcdsaSecretKey::from_bytes(e, Compression::Compressed).ok()?;
    let pq = MlKem768::encapsulate(&self.ek_pq, &mut ReplayRng(m));
    let (shared, capsule) = Hke::encapsulate_with(&self.ek_pq, &self.ek_t, &sk_e, pq);
    Some((HkeShared::from_bytes(*shared), capsule_from(&capsule)))
  }
}

/// A capsule from the `HKE_CAPSULE_LEN` bytes the combiner emits.
fn capsule_from(bytes: &[u8]) -> HkeCapsule {
  let mut out = [0u8; super::capsule::HKE_CAPSULE_LEN];
  out.copy_from_slice(bytes);
  HkeCapsule::from_bytes(out)
}

impl Eq for HkeEncapKey {}

impl Hash for HkeEncapKey {
  fn hash<H: Hasher>(&self, state: &mut H) {
    self.to_bytes().hash(state);
  }
}

impl PartialEq for HkeEncapKey {
  fn eq(&self, other: &Self) -> bool {
    self.ek_pq == other.ek_pq && self.ek_t == other.ek_t
  }
}

type_cvrt!(From<HkeEncapKey> for HkeEkBytes, |ek| {
  Self::from_bytes(ek.to_bytes())
});

type_cvrt!(TryFrom<HkeEkBytes> for HkeEncapKey, HkeError, |bytes| {
  Self::from_bytes(bytes.as_bytes())
});

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::hke::HkeDecapKey;
  use crate::tests::hke::*;

  #[cfg(feature = "serde")]
  use dash_dev::assert_json_rt;
  use dash_dev::{arr_from_hex, vec_from_hex};
  use rstest::rstest;

  /// Every valid vector encapsulates, under its `e` and `m`, to its capsule
  /// `c || E` and its `K`.
  #[rstest]
  fn elip_valid() {
    for v in vectors::<KeyGiven>("valid") {
      let expected = v.expected.unwrap();
      let ek = HkeDecapKey::from_bytes(&arr_from_hex(&v.given.msk))
        .unwrap()
        .encap_key();
      let (shared, capsule) = ek
        .encapsulate_derand(&arr_from_hex(&v.given.e), &arr_from_hex(&v.given.m))
        .unwrap();
      let c = concat(expected.c.as_ref().unwrap(), expected.e_bytes.as_ref().unwrap());
      assert_eq!(capsule.as_bytes().as_slice(), c, "{}", v.comment);
      assert_eq!(shared.as_bytes().as_slice(), vec_from_hex(&expected.k), "{}", v.comment);
    }
  }

  /// An encapsulation key at the edge of the ML-KEM check still encapsulates.
  #[rstest]
  fn elip_encaps_valid() {
    for v in vectors::<EncapsGiven>("encaps_valid") {
      let expected = v.expected.unwrap();
      let bytes = concat(&v.given.ek, &v.given.b);
      let ek = HkeEncapKey::from_bytes(&bytes.as_slice().try_into().unwrap()).unwrap();
      let (shared, capsule) = ek
        .encapsulate_derand(&arr_from_hex(&v.given.e), &arr_from_hex(&v.given.m))
        .unwrap();
      let c = concat(expected.c.as_ref().unwrap(), expected.e_bytes.as_ref().unwrap());
      assert_eq!(capsule.as_bytes().as_slice(), c, "{}", v.comment);
      assert_eq!(shared.as_bytes().as_slice(), vec_from_hex(&expected.k), "{}", v.comment);
    }
  }

  /// A bad point, a bad ML-KEM key, a key of the wrong length or an `e`
  /// outside `[1, n-1]` refuses to encapsulate.
  #[rstest]
  fn elip_encaps_failure() {
    for v in vectors::<EncapsGiven>("encaps_failure") {
      let bytes = concat(&v.given.ek, &v.given.b);
      let ek = <&[u8; HKE_EK_LEN]>::try_from(bytes.as_slice())
        .ok()
        .and_then(|bytes| HkeEncapKey::from_bytes(bytes).ok());
      let e = <[u8; 32]>::try_from(vec_from_hex(&v.given.e).as_slice()).ok();
      let m = <[u8; 32]>::try_from(vec_from_hex(&v.given.m).as_slice()).ok();
      let out = match (ek, e, m) {
        (Some(ek), Some(e), Some(m)) => ek.encapsulate_derand(&e, &m),
        _ => None,
      };
      assert!(out.is_none(), "{}", v.comment);
    }
  }

  #[rstest]
  fn encap_key_round_trips(alice_ek: HkeEncapKey) {
    assert_eq!(HkeEncapKey::from_bytes(&alice_ek.to_bytes()).unwrap(), alice_ek);
    assert_eq!(
      HkeEncapKey::try_from(HkeEkBytes::from(alice_ek.clone())).unwrap(),
      alice_ek
    );

    #[cfg(feature = "serde")]
    assert_json_rt(&alice_ek);
  }
}
