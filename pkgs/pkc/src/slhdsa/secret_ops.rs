//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! SLH-DSA-SHA2-192s secret key.

use super::context::SlhDsaCtxStr;
use super::public_ops::SlhDsaPublicKey;
use super::secret_bytes::{SlhDsaSkBytes, SLHDSA_SK_LEN};
use super::sig_ops::SlhDsaSignature;
use crate::prelude::*;

use dash_types::{qtypestr, type_cvrt};
use rand_core::CryptoRng;
use slh_dsa::{Sha2_192s, SigningKey, VerifyingKey};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use core::fmt::{Debug, Formatter, Result as FmtResult};

/// Length of each of `SK.seed`, `SK.prf` and `PK.seed`.
const N: usize = SLHDSA_SK_LEN / 3;

/// Derives the key, and the root of its top tree, from its three seeds.
fn expand(seed: &[u8; SLHDSA_SK_LEN]) -> Box<SigningKey<Sha2_192s>> {
  let (sk_seed, rest) = seed.split_at(N);
  let (sk_prf, pk_seed) = rest.split_at(N);
  Box::new(SigningKey::slh_keygen_internal(sk_seed, sk_prf, pk_seed))
}

/// An SLH-DSA-SHA2-192s secret key, held as its seeds.
pub struct SlhDsaSecretKey(
  // The box keeps moves to a pointer copy.
  Box<SigningKey<Sha2_192s>>,
);

impl SlhDsaSecretKey {
  /// Expands a key from its seeds.
  pub fn from_bytes(seed: &[u8; SLHDSA_SK_LEN]) -> Self {
    Self(expand(seed))
  }

  /// Generates a new random secret key.
  pub fn generate(rng: &mut impl CryptoRng) -> Self {
    let mut seed = Zeroizing::new([0u8; SLHDSA_SK_LEN]);
    rng.fill_bytes(&mut *seed);
    Self::from_bytes(&seed)
  }

  /// Emits the seeds the key expands from.
  pub fn to_bytes(&self) -> Zeroizing<[u8; SLHDSA_SK_LEN]> {
    let full = Zeroizing::new(self.0.to_bytes());
    let mut seed = Zeroizing::new([0u8; SLHDSA_SK_LEN]);
    seed.copy_from_slice(&full[..SLHDSA_SK_LEN]);
    seed
  }

  /// Derives the corresponding public key.
  pub fn public_key(&self) -> SlhDsaPublicKey {
    let vk: &VerifyingKey<Sha2_192s> = (*self.0).as_ref();
    SlhDsaPublicKey::from_inner(vk.clone())
  }

  /// Verifies that a public key matches this secret key.
  pub fn verify_pubkey(&self, pubkey: &SlhDsaPublicKey) -> bool {
    self.public_key() == *pubkey
  }

  /// Signs a message under a context string.
  ///
  /// Signing is deterministic, so repeated calls yield identical signatures.
  pub fn sign_message(&self, msg: &[u8], ctx: SlhDsaCtxStr<'_>) -> SlhDsaSignature {
    // The context type bounds its length, so the prefix is built here and
    // signing always succeeds.
    let prefix = [0, ctx.len_byte()];
    SlhDsaSignature::from_inner(self.0.slh_sign_internal(&[&prefix, ctx.as_bytes(), msg], None))
  }
}

impl Clone for SlhDsaSecretKey {
  fn clone(&self) -> Self {
    Self(self.0.clone())
  }
}

impl Debug for SlhDsaSecretKey {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    qtypestr(f, core::any::type_name::<Self>())?;
    f.write_str("(..)")
  }
}

impl Eq for SlhDsaSecretKey {}

impl PartialEq for SlhDsaSecretKey {
  fn eq(&self, other: &Self) -> bool {
    self.to_bytes().ct_eq(&*other.to_bytes()).into()
  }
}

impl Zeroize for SlhDsaSecretKey {
  /// Replaces the key with the expansion of zeroed seeds, dropping the old key.
  fn zeroize(&mut self) {
    self.0 = expand(&[0u8; SLHDSA_SK_LEN]);
  }
}

impl ZeroizeOnDrop for SlhDsaSecretKey {}

type_cvrt!(From<SlhDsaSecretKey> for SlhDsaSkBytes, |sk| {
  Self::from_bytes(*sk.to_bytes())
});

type_cvrt!(From<SlhDsaSkBytes> for SlhDsaSecretKey, |bytes| {
  Self::from_bytes(bytes.as_bytes())
});

type_cvrt!(From<SlhDsaSecretKey> for SigningKey<Sha2_192s>, |sk| {
  (*sk.0).clone()
});

type_cvrt!(From<SigningKey<Sha2_192s>> for SlhDsaSecretKey, |inner| {
  // Re-derives the key from its seeds, so its public root always matches them.
  Self::from_bytes(&Self(Box::new(inner.clone())).to_bytes())
});

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::slhdsa::SLHDSA_PK_LEN;
  use crate::tests::slhdsa::*;

  use dash_dev::rng::SeededRng;
  use dash_dev::{arr_from_hex, vec_from_hex};
  use rstest::rstest;
  use serde::Deserialize;

  #[derive(Deserialize)]
  struct KeygenCase {
    #[serde(rename = "tcId")]
    tc_id: u32,
    #[serde(rename = "skSeed")]
    sk_seed: String,
    #[serde(rename = "skPrf")]
    sk_prf: String,
    #[serde(rename = "pkSeed")]
    pk_seed: String,
    pk: String,
  }

  #[derive(Deserialize)]
  struct SignCase {
    #[serde(rename = "tcId")]
    tc_id: u32,
    sk: String,
    pk: String,
    message: String,
    context: String,
    signature: String,
  }

  #[rstest]
  fn acvp_keygen() {
    for case in acvp_cases::<KeygenCase>("slhdsa_sha2_192s_keygen") {
      let seed = arr_from_hex::<SLHDSA_SK_LEN>(&[case.sk_seed, case.sk_prf, case.pk_seed].concat());
      let sk = SlhDsaSecretKey::from_bytes(&seed);
      let pk = arr_from_hex::<SLHDSA_PK_LEN>(&case.pk);
      assert_eq!(sk.public_key().to_bytes(), pk, "tcId {}", case.tc_id);
      assert!(
        sk.verify_pubkey(&SlhDsaPublicKey::from_bytes(&pk)),
        "tcId {}",
        case.tc_id
      );
    }
  }

  /// The vectors carry the full secret key, whose seeds open it and must
  /// derive the public key.
  #[rstest]
  fn acvp_sign() {
    for case in acvp_cases::<SignCase>("slhdsa_sha2_192s_sign") {
      let full = vec_from_hex(&case.sk);
      let sk = SlhDsaSecretKey::from_bytes(&full[..SLHDSA_SK_LEN].try_into().unwrap());
      assert_eq!(
        sk.public_key().to_bytes().as_slice(),
        vec_from_hex(&case.pk),
        "tcId {}",
        case.tc_id
      );

      let ctx = vec_from_hex(&case.context);
      let sig = sk.sign_message(&vec_from_hex(&case.message), SlhDsaCtxStr::from_bytes(&ctx).unwrap());
      assert_eq!(
        sig.to_bytes().as_slice(),
        vec_from_hex(&case.signature),
        "tcId {}",
        case.tc_id
      );
    }
  }

  #[rstest]
  fn reference_key_round_trips(alice_sk: SlhDsaSecretKey) {
    assert_eq!(SlhDsaSecretKey::from(SlhDsaSkBytes::from(alice_sk.clone())), alice_sk);
  }

  #[rstest]
  fn generate_yields_a_working_key() {
    let mut rng = SeededRng(1);
    let sk = SlhDsaSecretKey::generate(&mut rng);
    let sig = sk.sign_message(MSG, SlhDsaCtxStr::default());

    assert_eq!(
      sk.public_key().verify_message(MSG, SlhDsaCtxStr::default(), &sig),
      Ok(())
    );
    assert_ne!(sk, SlhDsaSecretKey::generate(&mut rng));
  }

  #[rstest]
  fn verify_pubkey_refuses_another_key(alice_sk: SlhDsaSecretKey, bob_sk: SlhDsaSecretKey) {
    assert!(!alice_sk.verify_pubkey(&bob_sk.public_key()));
  }

  #[rstest]
  fn zeroize_clears_seed(alice_sk: SlhDsaSecretKey) {
    let mut sk = alice_sk;
    sk.zeroize();
    assert_eq!(*sk.to_bytes(), [0u8; SLHDSA_SK_LEN]);
    assert_eq!(
      sk.public_key(),
      SlhDsaSecretKey::from_bytes(&[0u8; SLHDSA_SK_LEN]).public_key()
    );
  }

  #[rstest]
  fn backend_roundtrip(alice_sk: SlhDsaSecretKey) {
    let inner = SigningKey::from(&alice_sk);
    assert_eq!(inner.to_bytes()[..SLHDSA_SK_LEN], *alice_sk.to_bytes());
    assert_eq!(SlhDsaSecretKey::from(inner), alice_sk);
  }

  #[rstest]
  fn backend_conversion_rederives_the_public_root(alice_sk: SlhDsaSecretKey, alice_pk: SlhDsaPublicKey) {
    // The backend encoding ends with the public root, which follows the seeds.
    let mut bytes = SigningKey::from(&alice_sk).to_bytes();
    bytes[SLHDSA_SK_LEN] ^= 1;
    let mismatched = SigningKey::<Sha2_192s>::try_from(bytes.as_slice()).ok();
    let wrapped = mismatched
      .clone()
      .map(|inner| SlhDsaSecretKey(Box::new(inner)).public_key());
    assert_ne!(wrapped, Some(alice_pk.clone()));
    assert_eq!(
      mismatched.map(|inner| SlhDsaSecretKey::from(inner).public_key()),
      Some(alice_pk)
    );
  }
}
