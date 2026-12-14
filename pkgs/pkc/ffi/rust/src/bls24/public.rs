//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Public keys and the operations they start.

use crate::bls::id::ShareId;
use crate::bls24::parse_all;
use crate::bls24::signature::Signature;
use crate::prelude::*;
use crate::status::Status;

use dash_pkc::bls24::{Bls24PkShare, Bls24PublicKey, BLS24_PK_LEN, BLS24_SK_LEN};
use dash_pkc::dh::{Bls24EsEnvelope, Bls24EsMultiEnvelope};
use rand_core::CryptoRng;

/// A public key, laid out as `dashpkc_bls24_pk`.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[repr(C)]
pub struct PublicKey {
  bytes: [u8; BLS24_PK_LEN],
}

impl PublicKey {
  pub(crate) fn new(pk: &Bls24PublicKey) -> Self {
    Self { bytes: pk.to_bytes() }
  }

  /// Decodes the key bytes.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24PublicKey::from_bytes`] does.
  pub(crate) fn parse(&self) -> Result<Bls24PublicKey, Status> {
    Ok(Bls24PublicKey::from_bytes(&self.bytes)?)
  }

  /// Parses `bytes`.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24PublicKey::from_bytes`] does.
  pub(crate) fn from_bytes(bytes: &[u8; BLS24_PK_LEN]) -> Result<Self, Status> {
    Ok(Self::new(&Bls24PublicKey::from_bytes(bytes)?))
  }

  /// Verifies `sig` over a 32-byte digest.
  ///
  /// # Errors
  ///
  /// Returns `VerifyFailed` when `sig` does not verify, or fails as the
  /// parsers do.
  pub(crate) fn verify_digest(&self, digest: &[u8; 32], sig: &Signature) -> Result<(), Status> {
    Ok(self.parse()?.verify_digest(digest, &sig.parse()?)?)
  }

  /// Verifies `sig` over `msg`.
  ///
  /// # Errors
  ///
  /// Returns `VerifyFailed` when `sig` does not verify, or fails as the
  /// parsers do.
  pub(crate) fn verify_message(&self, msg: &[u8], sig: &Signature) -> Result<(), Status> {
    Ok(self.parse()?.verify_message(msg, &sig.parse()?)?)
  }

  /// Verifies the proof of possession `pop`.
  ///
  /// # Errors
  ///
  /// Returns `VerifyFailed` when `pop` does not verify, or fails as the
  /// parsers do.
  pub(crate) fn verify_possession(&self, pop: &Signature) -> Result<(), Status> {
    Ok(self.parse()?.verify_possession(&pop.parse()?)?)
  }

  /// Adds the generator times `tweak` to the key.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24PublicKey::add_tweak`] does, or as the parser does.
  pub(crate) fn add_tweak(&self, tweak: &[u8; BLS24_SK_LEN]) -> Result<Self, Status> {
    Ok(Self::new(&self.parse()?.add_tweak(tweak)?))
  }

  /// Multiplies the key by `tweak`.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24PublicKey::mul_tweak`] does, or as the parser does.
  pub(crate) fn mul_tweak(&self, tweak: &[u8; BLS24_SK_LEN]) -> Result<Self, Status> {
    Ok(Self::new(&self.parse()?.mul_tweak(tweak)?))
  }

  /// Negates the key.
  ///
  /// # Errors
  ///
  /// Fails as the parser does.
  pub(crate) fn negate(&self) -> Result<Self, Status> {
    Ok(Self::new(&self.parse()?.negate()?))
  }

  /// Sums `pks`.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24PublicKey::aggregate`] does, or as the parser does.
  pub(crate) fn aggregate(pks: &[Self]) -> Result<Self, Status> {
    let keys = parse_all(pks, Self::parse)?;
    let refs: Vec<_> = keys.iter().collect();
    Ok(Self::new(&Bls24PublicKey::aggregate(&refs)?))
  }

  /// Evaluates the polynomial with coefficients `pks`, constant term first,
  /// at `id`.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24PublicKey::derive_share`] does, or as the parser does.
  pub(crate) fn derive_share(pks: &[Self], id: &ShareId) -> Result<Self, Status> {
    let keys = parse_all(pks, Self::parse)?;
    let refs: Vec<_> = keys.iter().collect();
    Ok(Self::new(&Bls24PublicKey::derive_share(&refs, &id.to_pkc())?))
  }

  /// Interpolates the shares `pks`, each at the id of its index in `ids`, back
  /// to the constant term.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24PublicKey::recover_shares`] does, or as the parser does.
  pub(crate) fn recover_shares(pks: &[Self], ids: &[ShareId]) -> Result<Self, Status> {
    let shares = pks
      .iter()
      .zip(ids)
      .map(|(pk, id)| Ok(Bls24PkShare::new(id.to_pkc(), pk.parse()?)))
      .collect::<Result<Vec<_>, Status>>()?;
    let refs: Vec<_> = shares.iter().collect();
    Ok(Self::new(&Bls24PublicKey::recover_shares(&refs)?))
  }

  /// Encrypts `plaintext` to the key under an ephemeral key from `rng`,
  /// authenticating `aad` alongside it.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24PublicKey::encrypt_es_aes256gcm_hkdfsha256`] does, or as
  /// the parser does.
  pub(crate) fn encrypt_es_aes256gcm_hkdfsha256(
    &self,
    plaintext: &[u8],
    aad: &[u8],
    rng: &mut impl CryptoRng,
  ) -> Result<Bls24EsEnvelope, Status> {
    Ok(self.parse()?.encrypt_es_aes256gcm_hkdfsha256(plaintext, aad, rng)?)
  }

  /// Encrypts one plaintext per key in `recipients` under one ephemeral key
  /// from `rng`, authenticating `aad` alongside each.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24PublicKey::encrypt_multi_es_aes256gcm_hkdfsha256`] does,
  /// or as the parser does.
  pub(crate) fn encrypt_multi_es_aes256gcm_hkdfsha256(
    recipients: &[Self],
    plaintexts: &[&[u8]],
    aad: &[u8],
    rng: &mut impl CryptoRng,
  ) -> Result<Bls24EsMultiEnvelope, Status> {
    let keys = parse_all(recipients, Self::parse)?;
    let refs: Vec<_> = keys.iter().collect();
    Ok(Bls24PublicKey::encrypt_multi_es_aes256gcm_hkdfsha256(
      &refs, plaintexts, aad, rng,
    )?)
  }
}
