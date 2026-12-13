//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! HKE decapsulation key.

use super::capsule::{HkeCapsule, HkeShared};
use super::decap_bytes::{HkeDkBytes, HKE_DK_LEN};
use super::elip::Hke;
use super::encap_ops::HkeEncapKey;
use super::error::HkeError;
use crate::ecdsa::{EcdsaPublicKey, EcdsaSecretKey};
use crate::mlkem::{MlKemDecapKey, MlKemEncapKey};

use dash_types::{qtypestr, type_cvrt};
use rand_core::CryptoRng;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use core::fmt::{Debug, Formatter, Result as FmtResult};

/// An HKE decapsulation key, the 32-byte master secret `msk`.
///
/// Holds `msk` beside the ML-KEM-768 and secp256k1 keys it expands to. Only
/// `msk` is ever emitted, so every key enters through it.
pub struct HkeDecapKey {
  seed: [u8; HKE_DK_LEN],
  dk_pq: MlKemDecapKey,
  ek_pq: MlKemEncapKey,
  dk_t: EcdsaSecretKey,
  ek_t: EcdsaPublicKey,
}

impl HkeDecapKey {
  /// Expands a master secret, as `expandDecapsulationKey`.
  ///
  /// `msk` keys both components, so a seed reused as a secp256k1 signing key
  /// falls with that key even while ML-KEM holds. Take it fresh from
  /// `generate`, or from a PRF under a dedicated quantum-secure secret.
  ///
  /// # Errors
  ///
  /// Returns `InvalidDecapKey` when `msk` expands to the zero scalar, which
  /// a uniform `msk` does with probability `2^-255`.
  pub fn from_bytes(seed: &[u8; HKE_DK_LEN]) -> Result<Self, HkeError> {
    let (dk_pq, ek_pq, dk_t, ek_t) = Hke::expand(seed).ok_or(HkeError::InvalidDecapKey)?;
    Ok(Self {
      seed: *seed,
      dk_pq,
      ek_pq,
      dk_t,
      ek_t,
    })
  }

  /// Generates a new random decapsulation key.
  pub fn generate(rng: &mut impl CryptoRng) -> Self {
    loop {
      let mut seed = Zeroizing::new([0u8; HKE_DK_LEN]);
      rng.fill_bytes(&mut *seed);
      if let Ok(dk) = Self::from_bytes(&seed) {
        return dk;
      }
    }
  }

  /// Emits the master secret.
  pub fn to_bytes(&self) -> Zeroizing<[u8; HKE_DK_LEN]> {
    Zeroizing::new(self.seed)
  }

  /// Derives the corresponding encapsulation key.
  pub fn encap_key(&self) -> HkeEncapKey {
    HkeEncapKey::from_parts(self.ek_pq.clone(), self.ek_t)
  }

  /// Verify that an encapsulation key matches this decapsulation key.
  pub fn verify_encap_key(&self, encap_key: &HkeEncapKey) -> bool {
    self.ek_pq == encap_key.ek_pq && self.ek_t == encap_key.ek_t
  }

  /// Recovers the shared secret a capsule carries.
  ///
  /// A well-formed capsule addressed to another key yields an unrelated
  /// secret, so `Ok` leaves the recipient unconfirmed. AEAD authentication or
  /// key confirmation settles it.
  ///
  /// # Errors
  ///
  /// Returns `InvalidCapsule` when the capsule's point does not lift.
  pub fn decapsulate(&self, capsule: &HkeCapsule) -> Result<HkeShared, HkeError> {
    let shared = Hke::decapsulate(&self.dk_pq, &self.ek_pq, &self.dk_t, &self.ek_t, capsule.as_bytes())
      .ok_or(HkeError::InvalidCapsule)?;
    Ok(HkeShared::from_bytes(*shared))
  }
}

impl Clone for HkeDecapKey {
  fn clone(&self) -> Self {
    Self {
      seed: self.seed,
      dk_pq: self.dk_pq.clone(),
      ek_pq: self.ek_pq.clone(),
      dk_t: self.dk_t.clone(),
      ek_t: self.ek_t,
    }
  }
}

impl Debug for HkeDecapKey {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    qtypestr(f, core::any::type_name::<Self>())?;
    f.write_str("(..)")
  }
}

impl Eq for HkeDecapKey {}

impl PartialEq for HkeDecapKey {
  fn eq(&self, other: &Self) -> bool {
    self.seed.ct_eq(&other.seed).into()
  }
}

impl ZeroizeOnDrop for HkeDecapKey {}

impl Drop for HkeDecapKey {
  /// Overwrites the master secret; the component keys wipe their own.
  fn drop(&mut self) {
    self.seed.zeroize();
  }
}

type_cvrt!(From<HkeDecapKey> for HkeDkBytes, |dk| {
  Self::from_bytes(*dk.to_bytes())
});

type_cvrt!(TryFrom<HkeDkBytes> for HkeDecapKey, HkeError, |bytes| {
  Self::from_bytes(bytes.as_bytes())
});

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::hke::HKE_CAPSULE_LEN;
  use crate::tests::hke::*;

  use dash_dev::rng::SeededRng;
  use dash_dev::{arr_from_hex, vec_from_hex};
  use rstest::rstest;

  /// The capsule `c || E` of a vector, or `None` when its parts do not add up
  /// to one.
  fn capsule(given: &DecapsGiven) -> Option<HkeCapsule> {
    HkeCapsule::try_from(concat(&given.c, &given.e_bytes).as_slice()).ok()
  }

  /// Every valid vector's master secret expands to its public key, and its
  /// capsule decapsulates to its `K`.
  #[rstest]
  fn elip_valid() {
    for v in vectors::<KeyGiven>("valid") {
      let expected = v.expected.unwrap();
      let dk = HkeDecapKey::from_bytes(&arr_from_hex(&v.given.msk)).unwrap();
      let ek = concat(expected.ek.as_ref().unwrap(), expected.b.as_ref().unwrap());
      assert_eq!(dk.encap_key().to_bytes().as_slice(), ek, "{}", v.comment);

      let capsule = concat(expected.c.as_ref().unwrap(), expected.e_bytes.as_ref().unwrap());
      let shared = dk
        .decapsulate(&HkeCapsule::try_from(capsule.as_slice()).unwrap())
        .unwrap();
      assert_eq!(shared.as_bytes().as_slice(), vec_from_hex(&expected.k), "{}", v.comment);
    }
  }

  /// A capsule not made for the key still decapsulates, to an unrelated `K`.
  #[rstest]
  fn elip_implicit_rejection() {
    for v in vectors::<DecapsGiven>("implicit_rejection") {
      let dk = HkeDecapKey::from_bytes(&arr_from_hex(&v.given.msk)).unwrap();
      let shared = dk.decapsulate(&capsule(&v.given).unwrap()).unwrap();
      assert_eq!(
        shared.as_bytes().as_slice(),
        vec_from_hex(&v.expected.unwrap().k),
        "{}",
        v.comment
      );
    }
  }

  /// A capsule of the wrong length cannot be built, and one whose point does
  /// not lift fails to decapsulate.
  #[rstest]
  fn elip_decaps_failure() {
    for v in vectors::<DecapsGiven>("decaps_failure") {
      let dk = HkeDecapKey::from_bytes(&arr_from_hex(&v.given.msk)).unwrap();
      if let Some(capsule) = capsule(&v.given) {
        assert_eq!(dk.decapsulate(&capsule), Err(HkeError::InvalidCapsule), "{}", v.comment);
      } else {
        assert_ne!(
          concat(&v.given.c, &v.given.e_bytes).len(),
          HKE_CAPSULE_LEN,
          "{}",
          v.comment
        );
      }
    }
  }

  #[rstest]
  fn generate_yields_a_working_key() {
    let mut rng = SeededRng(1);
    let dk = HkeDecapKey::generate(&mut rng);
    let (shared, capsule) = dk.encap_key().encapsulate(&mut rng);
    assert_eq!(dk.decapsulate(&capsule).unwrap(), shared);
    assert_eq!(HkeDecapKey::from_bytes(&dk.to_bytes()).unwrap(), dk);
  }

  #[rstest]
  fn key_round_trips(alice_dk: HkeDecapKey) {
    assert_eq!(*alice_dk.to_bytes(), ALICE_DK);
    assert_eq!(
      HkeDecapKey::try_from(HkeDkBytes::from(alice_dk.clone())).unwrap(),
      alice_dk
    );
  }

  #[rstest]
  fn verify_encap_key_matches(alice_dk: HkeDecapKey, bob_dk: HkeDecapKey) {
    assert!(alice_dk.verify_encap_key(&alice_dk.encap_key()));
    assert!(!alice_dk.verify_encap_key(&bob_dk.encap_key()));
  }
}
