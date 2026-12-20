//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! ML-DSA-65 secret key.

use super::context::MlDsaCtxStr;
use super::error::MlDsaError;
use super::public_ops::MlDsaPublicKey;
use super::secret_bytes::{MlDsaSkBytes, MLDSA_SK_LEN};
use super::sig_ops::MlDsaSignature;
use crate::prelude::*;

use dash_types::{qtypestr, type_cvrt};
use ml_dsa::{ExpandedSigningKey, MlDsa65, Seed, SigningKey};
use rand_core::CryptoRng;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use core::fmt::{Debug, Formatter, Result as FmtResult};

/// Expands a seed, wiping the array built for the backend.
fn expand(seed: &[u8; MLDSA_SK_LEN]) -> Box<ExpandedSigningKey<MlDsa65>> {
  let seed = Zeroizing::new(Seed::from(*seed));
  Box::new(ExpandedSigningKey::from_seed(&seed))
}

/// An ML-DSA-65 secret key, held as its seed.
pub struct MlDsaSecretKey {
  // The expanded key holds only its expansion, so `to_bytes` reads this
  // copy. The box keeps moves to a pointer copy.
  seed: Box<[u8; MLDSA_SK_LEN]>,
  inner: Box<ExpandedSigningKey<MlDsa65>>,
}

impl MlDsaSecretKey {
  /// Expands a key from its seed.
  pub fn from_bytes(seed: &[u8; MLDSA_SK_LEN]) -> Self {
    Self {
      seed: Box::new(*seed),
      inner: expand(seed),
    }
  }

  /// Generates a new random secret key.
  pub fn generate(rng: &mut impl CryptoRng) -> Self {
    let mut seed = Zeroizing::new([0u8; MLDSA_SK_LEN]);
    rng.fill_bytes(&mut *seed);
    Self::from_bytes(&seed)
  }

  /// Emits the seed the key expands from.
  pub fn to_bytes(&self) -> Zeroizing<[u8; MLDSA_SK_LEN]> {
    Zeroizing::new(*self.seed)
  }

  /// Derives the corresponding public key.
  pub fn public_key(&self) -> MlDsaPublicKey {
    MlDsaPublicKey::from_inner(self.inner.verifying_key())
  }

  /// Verifies that a public key matches this secret key.
  pub fn verify_pubkey(&self, pubkey: &MlDsaPublicKey) -> bool {
    self.public_key() == *pubkey
  }

  /// Signs a message under a context string.
  ///
  /// Signing derives its randomness from the key and message, so repeated
  /// calls yield identical signatures.
  ///
  /// # Errors
  ///
  /// Returns `SignFailed` when the rejection loop exhausts its bound.
  pub fn sign_message(&self, msg: &[u8], ctx: MlDsaCtxStr<'_>) -> Result<MlDsaSignature, MlDsaError> {
    self
      .inner
      .sign_deterministic(msg, ctx.as_bytes())
      .map(MlDsaSignature::from_inner)
      .map_err(|_| MlDsaError::SignFailed)
  }
}

impl Clone for MlDsaSecretKey {
  fn clone(&self) -> Self {
    Self {
      seed: self.seed.clone(),
      inner: self.inner.clone(),
    }
  }
}

impl Debug for MlDsaSecretKey {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    qtypestr(f, core::any::type_name::<Self>())?;
    f.write_str("(..)")
  }
}

impl Eq for MlDsaSecretKey {}

impl PartialEq for MlDsaSecretKey {
  fn eq(&self, other: &Self) -> bool {
    self.seed.ct_eq(&*other.seed).into()
  }
}

impl Zeroize for MlDsaSecretKey {
  /// Zeroes the seed and re-expands the key from it, dropping the old key.
  fn zeroize(&mut self) {
    self.seed.zeroize();
    self.inner = expand(&self.seed);
  }
}

impl ZeroizeOnDrop for MlDsaSecretKey {}

impl Drop for MlDsaSecretKey {
  fn drop(&mut self) {
    self.seed.zeroize();
  }
}

type_cvrt!(From<MlDsaSecretKey> for MlDsaSkBytes, |sk| {
  Self::from_bytes(*sk.to_bytes())
});

type_cvrt!(From<MlDsaSkBytes> for MlDsaSecretKey, |bytes| {
  Self::from_bytes(bytes.as_bytes())
});

type_cvrt!(From<MlDsaSecretKey> for SigningKey<MlDsa65>, |sk| {
  SigningKey::from_seed(&Zeroizing::new(Seed::from(*sk.seed)))
});

type_cvrt!(From<SigningKey<MlDsa65>> for MlDsaSecretKey, |inner| {
  let seed = Zeroizing::new(inner.to_seed());
  Self::from_bytes((*seed).as_ref())
});

#[cfg(test)]
mod tests {
  use super::*;
  use crate::mldsa::MLDSA_PK_LEN;
  use crate::tests::mldsa::*;

  use dash_dev::rng::SeededRng;
  use dash_dev::{arr_from_hex, vec_from_hex, Corpus, WycheExpected};
  use rstest::rstest;
  use serde::Deserialize;

  #[derive(Deserialize)]
  struct Group {
    #[serde(rename = "privateSeed")]
    seed: String,
    #[serde(rename = "publicKey")]
    pk: Option<String>,
    tests: Vec<SignCase>,
  }

  #[derive(Deserialize)]
  struct SignCase {
    #[serde(rename = "tcId")]
    tc_id: u32,
    #[serde(default)]
    msg: String,
    ctx: Option<String>,
    #[serde(default)]
    flags: Vec<String>,
    sig: String,
    result: WycheExpected,
  }

  /// The invalid cases carry a seed of the wrong length, which the types
  /// refuse, or an overlong context. Cases flagged `Internal` sign a bare
  /// digest and `Randomized` ones draw fresh randomness, so both are skipped.
  #[rstest]
  fn wycheproof_sign() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "mldsa_65_sign_seed");
    for group in corpus.vectors::<Group>("testGroups") {
      let seed = <[u8; MLDSA_SK_LEN]>::try_from(vec_from_hex(&group.seed).as_slice());
      let Ok(seed) = seed else {
        for case in &group.tests {
          assert_eq!(case.result, WycheExpected::Invalid, "tcId {}", case.tc_id);
        }
        continue;
      };
      let sk = MlDsaSecretKey::from_bytes(&seed);
      let pk = group.pk.as_deref().map(arr_from_hex::<MLDSA_PK_LEN>);
      assert_eq!(Some(sk.public_key().to_bytes()), pk);
      assert_eq!(
        pk.map(|pk| sk.verify_pubkey(&MlDsaPublicKey::from_bytes(&pk))),
        Some(true)
      );

      for case in group.tests {
        if case.flags.iter().any(|flag| flag == "Internal" || flag == "Randomized") {
          continue;
        }
        let ctx = vec_from_hex(case.ctx.as_deref().unwrap_or(""));
        let sig = MlDsaCtxStr::from_bytes(&ctx).and_then(|ctx| sk.sign_message(&vec_from_hex(&case.msg), ctx));
        let Ok(sig) = sig else {
          assert_eq!(case.result, WycheExpected::Invalid, "tcId {}", case.tc_id);
          continue;
        };
        assert_eq!(case.result, WycheExpected::Valid, "tcId {}", case.tc_id);
        assert_eq!(
          sig.to_bytes().as_slice(),
          vec_from_hex(&case.sig),
          "tcId {}",
          case.tc_id
        );
      }
    }
  }

  #[rstest]
  fn reference_key_round_trips(alice_sk: MlDsaSecretKey) {
    assert_eq!(MlDsaSecretKey::from(MlDsaSkBytes::from(alice_sk.clone())), alice_sk);
  }

  #[rstest]
  fn generate_yields_a_working_key() {
    let mut rng = SeededRng(1);
    let sk = MlDsaSecretKey::generate(&mut rng);
    let sig = sk.sign_message(MSG, MlDsaCtxStr::default());

    assert_eq!(
      sig.and_then(|sig| sk.public_key().verify_message(MSG, MlDsaCtxStr::default(), &sig)),
      Ok(())
    );
    assert_ne!(sk, MlDsaSecretKey::generate(&mut rng));
  }

  #[rstest]
  fn verify_pubkey_refuses_another_key(alice_sk: MlDsaSecretKey, bob_sk: MlDsaSecretKey) {
    assert!(!alice_sk.verify_pubkey(&bob_sk.public_key()));
  }

  #[rstest]
  fn zeroize_clears_seed(alice_sk: MlDsaSecretKey) {
    let mut sk = alice_sk;
    sk.zeroize();
    assert_eq!(*sk.to_bytes(), [0u8; MLDSA_SK_LEN]);
    assert_eq!(
      sk.public_key(),
      MlDsaSecretKey::from_bytes(&[0u8; MLDSA_SK_LEN]).public_key()
    );
  }

  #[rstest]
  fn backend_roundtrip(alice_sk: MlDsaSecretKey) {
    let inner = SigningKey::from(&alice_sk);
    assert_eq!(<[u8; MLDSA_SK_LEN]>::from(inner.to_seed()), *alice_sk.to_bytes());
    assert_eq!(MlDsaSecretKey::from(inner), alice_sk);
  }
}
