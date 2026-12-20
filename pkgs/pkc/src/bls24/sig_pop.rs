//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Proof-of-possession signing and verification.

use super::public_ops::Bls24PublicKey;
use super::secret_ops::Bls24SecretKey;
use super::sig_ops::Bls24Signature;
use crate::bls::BlsError;

impl Bls24SecretKey {
  /// Produce a proof of possession by signing the serialized public key.
  pub fn prove_possession(&self) -> Bls24Signature {
    Bls24Signature(self.0.prove_possession())
  }
}

impl Bls24PublicKey {
  /// Verify a proof of possession against this key.
  ///
  /// # Errors
  ///
  /// Returns `VerifyFailed` on mismatch.
  pub fn verify_possession(&self, pop: &Bls24Signature) -> Result<(), BlsError> {
    self.0.verify_possession(&pop.0).map_err(|_| BlsError::VerifyFailed)
  }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::prelude::*;
  use crate::tests::bls24::{nested_rows, SEEDS};

  use dash_dev::{arr_from_hex, vec_from_hex};
  use rstest::rstest;
  use serde::Deserialize;

  #[rstest]
  fn possession_proofs_bind_their_key() {
    let sk = Bls24SecretKey::from_ikm(&SEEDS[0]).unwrap();
    let other = Bls24SecretKey::from_ikm(&SEEDS[1]).unwrap().public_key();
    let proof = sk.prove_possession();
    assert_eq!(sk.public_key().verify_possession(&proof), Ok(()));
    assert_eq!(other.verify_possession(&proof), Err(BlsError::VerifyFailed));
  }

  #[derive(Deserialize)]
  struct SignVector {
    sk: Option<String>,
    pk: String,
    sig: String,
    pop: String,
  }

  /// SkToPk, Sign and PopProve against SageMath, and their verification. A
  /// row without `sk` is keyed by its secret key in hex.
  #[rstest]
  fn signing_matches_vectors() {
    for (key, msg, v) in nested_rows::<SignVector>("sign") {
      let sk = Bls24SecretKey::from_bytes(&arr_from_hex(v.sk.as_deref().unwrap_or(&key))).unwrap();
      let pk = Bls24PublicKey::from_bytes(&arr_from_hex(&v.pk)).unwrap();
      let sig = Bls24Signature::from_bytes(&arr_from_hex(&v.sig)).unwrap();
      let pop = Bls24Signature::from_bytes(&arr_from_hex(&v.pop)).unwrap();
      let signed = vec_from_hex(&msg);
      assert_eq!(sk.public_key(), pk, "{key}, {msg}");
      assert_eq!(sk.sign_message(&signed), sig, "{key}, {msg}");
      assert_eq!(sk.prove_possession(), pop, "{key}, {msg}");
      assert_eq!(pk.verify_message(&signed, &sig), Ok(()));
      assert_eq!(pk.verify_possession(&pop), Ok(()));
    }
  }
}
