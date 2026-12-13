//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Proof-of-possession signing and verification.

use super::error::Bls24Error;
use super::public_ops::Bls24PublicKey;
use super::secret_ops::Bls24SecretKey;
use super::sig_ops::Bls24Signature;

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
  pub fn verify_possession(&self, pop: &Bls24Signature) -> Result<(), Bls24Error> {
    self.0.verify_possession(&pop.0).map_err(|_| Bls24Error::VerifyFailed)
  }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::tests::bls24::SEEDS;

  use rstest::rstest;

  #[rstest]
  fn possession_proofs_bind_their_key() {
    let sk = Bls24SecretKey::from_ikm(&SEEDS[0]).unwrap();
    let other = Bls24SecretKey::from_ikm(&SEEDS[1]).unwrap().public_key();
    let proof = sk.prove_possession();
    assert_eq!(sk.public_key().verify_possession(&proof), Ok(()));
    assert_eq!(other.verify_possession(&proof), Err(Bls24Error::VerifyFailed));
  }
}
