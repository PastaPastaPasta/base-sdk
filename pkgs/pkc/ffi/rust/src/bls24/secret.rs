//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Secret keys and the operations they start.

use crate::bls::id::ShareId;
use crate::bls24::parse_all;
use crate::bls24::public::PublicKey;
use crate::bls24::shared::Shared;
use crate::bls24::signature::Signature;
use crate::prelude::*;
use crate::status::Status;

use dash_pkc::bls24::{Bls24SecretKey, Bls24SkShare, BLS24_SK_LEN};
use dash_pkc::dh::{Bls24EsEnvelope, Bls24EsMultiEnvelope};
use rand_core::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use core::fmt;

/// A secret key, laid out as `dashpkc_bls24_sk` and wiped on drop.
#[derive(Clone)]
#[repr(C)]
pub struct SecretKey {
  bytes: [u8; BLS24_SK_LEN],
}

impl SecretKey {
  pub(crate) fn new(sk: &Bls24SecretKey) -> Self {
    Self { bytes: *sk.to_bytes() }
  }

  /// Decodes the key bytes.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24SecretKey::from_bytes`] does.
  pub(crate) fn parse(&self) -> Result<Bls24SecretKey, Status> {
    Ok(Bls24SecretKey::from_bytes(&self.bytes)?)
  }

  /// Parses `bytes`.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24SecretKey::from_bytes`] does.
  pub(crate) fn from_bytes(bytes: &[u8; BLS24_SK_LEN]) -> Result<Self, Status> {
    Ok(Self::new(&Bls24SecretKey::from_bytes(bytes)?))
  }

  /// Derives a key from the keying material `ikm`.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24SecretKey::from_ikm`] does.
  pub(crate) fn from_ikm(ikm: &[u8]) -> Result<Self, Status> {
    Ok(Self::new(&Bls24SecretKey::from_ikm(ikm)?))
  }

  /// Generates a key from `rng`.
  pub(crate) fn generate(rng: &mut impl CryptoRng) -> Self {
    Self::new(&Bls24SecretKey::generate(rng))
  }

  /// Derives the public key.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24SecretKey::from_bytes`] does.
  pub(crate) fn public_key(&self) -> Result<PublicKey, Status> {
    Ok(PublicKey::new(&self.parse()?.public_key()))
  }

  /// Checks that `pk` is the key's public key.
  ///
  /// # Errors
  ///
  /// Returns `VerifyFailed` when it is not, or fails as the parsers do.
  pub(crate) fn verify_pubkey(&self, pk: &PublicKey) -> Result<(), Status> {
    if self.parse()?.verify_pubkey(&pk.parse()?) {
      Ok(())
    } else {
      Err(Status::VerifyFailed)
    }
  }

  /// Signs a 32-byte digest.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24SecretKey::from_bytes`] does.
  pub(crate) fn sign_digest(&self, digest: &[u8; 32]) -> Result<Signature, Status> {
    Ok(Signature::new(&self.parse()?.sign_digest(digest)))
  }

  /// Signs `msg`, hashed to the curve.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24SecretKey::from_bytes`] does.
  pub(crate) fn sign_message(&self, msg: &[u8]) -> Result<Signature, Status> {
    Ok(Signature::new(&self.parse()?.sign_message(msg)))
  }

  /// Proves possession of the key.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24SecretKey::from_bytes`] does.
  pub(crate) fn prove_possession(&self) -> Result<Signature, Status> {
    Ok(Signature::new(&self.parse()?.prove_possession()))
  }

  /// Adds `tweak` to the key, modulo the group order.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24SecretKey::add_tweak`] does, or as the parser does.
  pub(crate) fn add_tweak(&self, tweak: &[u8; BLS24_SK_LEN]) -> Result<Self, Status> {
    Ok(Self::new(&self.parse()?.add_tweak(tweak)?))
  }

  /// Multiplies the key by `tweak`, modulo the group order.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24SecretKey::mul_tweak`] does, or as the parser does.
  pub(crate) fn mul_tweak(&self, tweak: &[u8; BLS24_SK_LEN]) -> Result<Self, Status> {
    Ok(Self::new(&self.parse()?.mul_tweak(tweak)?))
  }

  /// Negates the key, modulo the group order.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24SecretKey::negate`] does, or as the parser does.
  pub(crate) fn negate(&self) -> Result<Self, Status> {
    Ok(Self::new(&self.parse()?.negate()?))
  }

  /// Sums `sks`, modulo the group order.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24SecretKey::aggregate`] does, or as the parser does.
  pub(crate) fn aggregate(sks: &[Self]) -> Result<Self, Status> {
    let keys = parse_all(sks, Self::parse)?;
    let refs: Vec<_> = keys.iter().collect();
    Ok(Self::new(&Bls24SecretKey::aggregate(&refs)?))
  }

  /// Splits the key into one share per id in `ids`, any `threshold` of which
  /// recover it, drawing the polynomial from `rng`.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24SecretKey::split`] does, or as the parser does.
  pub(crate) fn split(
    &self,
    threshold: usize,
    ids: &[ShareId],
    rng: &mut impl CryptoRng,
  ) -> Result<Zeroizing<Vec<Self>>, Status> {
    let ids: Vec<_> = ids.iter().map(ShareId::to_pkc).collect();
    let shares = Zeroizing::new(self.parse()?.split(threshold, &ids, rng)?);
    Ok(Zeroizing::new(
      shares.iter().map(|share| Self::new(share.secret_key())).collect(),
    ))
  }

  /// Evaluates the polynomial with coefficients `sks`, constant term first,
  /// at `id`.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24SecretKey::derive_share`] does, or as the parser does.
  pub(crate) fn derive_share(sks: &[Self], id: &ShareId) -> Result<Self, Status> {
    let keys = parse_all(sks, Self::parse)?;
    let refs: Vec<_> = keys.iter().collect();
    Ok(Self::new(&Bls24SecretKey::derive_share(&refs, &id.to_pkc())?))
  }

  /// Interpolates the shares `sks`, each at the id of its index in `ids`, back
  /// to the constant term.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24SecretKey::recover_shares`] does, or as the parser does.
  pub(crate) fn recover_shares(sks: &[Self], ids: &[ShareId]) -> Result<Self, Status> {
    // One allocation holds every share, so each is dropped where it was parsed.
    let mut shares = Vec::with_capacity(sks.len().min(ids.len()));
    for (sk, id) in sks.iter().zip(ids) {
      shares.push(Bls24SkShare::new(id.to_pkc(), sk.parse()?));
    }
    let refs: Vec<_> = shares.iter().collect();
    Ok(Self::new(&Bls24SecretKey::recover_shares(&refs)?))
  }

  /// Computes the Diffie-Hellman shared key with `peer`.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24SecretKey::dh_exchange`] does, or as the parsers do.
  pub(crate) fn dh_exchange(&self, peer: &PublicKey) -> Result<Shared, Status> {
    Ok(Shared::new(&self.parse()?.dh_exchange(&peer.parse()?)?))
  }

  /// Decrypts `envelope` at the recipient index `index`, checking `aad`
  /// alongside it.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24SecretKey::decrypt_es_aes256gcm_hkdfsha256`] does, or as
  /// the parser does.
  pub(crate) fn decrypt_es_aes256gcm_hkdfsha256(
    &self,
    envelope: &Bls24EsEnvelope,
    index: usize,
    aad: &[u8],
  ) -> Result<Zeroizing<Vec<u8>>, Status> {
    Ok(self.parse()?.decrypt_es_aes256gcm_hkdfsha256(envelope, index, aad)?)
  }

  /// Decrypts the ciphertext at the recipient index `index` out of `multi`,
  /// checking `aad` alongside it.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24SecretKey::decrypt_multi_es_aes256gcm_hkdfsha256`] does,
  /// or as the parser does.
  pub(crate) fn decrypt_multi_es_aes256gcm_hkdfsha256(
    &self,
    multi: &Bls24EsMultiEnvelope,
    index: usize,
    aad: &[u8],
  ) -> Result<Zeroizing<Vec<u8>>, Status> {
    Ok(self.parse()?.decrypt_multi_es_aes256gcm_hkdfsha256(multi, index, aad)?)
  }
}

impl Drop for SecretKey {
  fn drop(&mut self) {
    self.zeroize();
  }
}

impl fmt::Debug for SecretKey {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("SecretKey").finish_non_exhaustive()
  }
}

impl Zeroize for SecretKey {
  fn zeroize(&mut self) {
    self.bytes.zeroize();
  }
}

impl ZeroizeOnDrop for SecretKey {}
