//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Signatures and the operations they start.

use crate::bls::id::ShareId;
use crate::bls24::parse_all;
use crate::bls24::public::PublicKey;
use crate::prelude::*;
use crate::status::Status;

use dash_pkc::bls24::{Bls24SigShare, Bls24Signature, BLS24_SIG_LEN};

/// A signature, laid out as `dashpkc_bls24_sig`.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[repr(C)]
pub struct Signature {
  bytes: [u8; BLS24_SIG_LEN],
}

impl Signature {
  pub(crate) fn new(sig: &Bls24Signature) -> Self {
    Self { bytes: sig.to_bytes() }
  }

  /// Decodes the signature bytes.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24Signature::from_bytes`] does.
  pub(crate) fn parse(&self) -> Result<Bls24Signature, Status> {
    Ok(Bls24Signature::from_bytes(&self.bytes)?)
  }

  /// Parses `bytes`.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24Signature::from_bytes`] does.
  pub(crate) fn from_bytes(bytes: &[u8; BLS24_SIG_LEN]) -> Result<Self, Status> {
    Ok(Self::new(&Bls24Signature::from_bytes(bytes)?))
  }

  /// Sums `sigs`.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24Signature::aggregate`] does, or as the parser does.
  pub(crate) fn aggregate(sigs: &[Self]) -> Result<Self, Status> {
    let all = parse_all(sigs, Self::parse)?;
    let refs: Vec<_> = all.iter().collect();
    Ok(Self::new(&Bls24Signature::aggregate(&refs)?))
  }

  /// Evaluates the polynomial with coefficients `sigs`, constant term first,
  /// at `id`.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24Signature::derive_share`] does, or as the parser does.
  pub(crate) fn derive_share(sigs: &[Self], id: &ShareId) -> Result<Self, Status> {
    let all = parse_all(sigs, Self::parse)?;
    let refs: Vec<_> = all.iter().collect();
    Ok(Self::new(&Bls24Signature::derive_share(&refs, &id.to_pkc())?))
  }

  /// Interpolates the shares `sigs`, each at the id of its index in `ids`,
  /// back to the constant term.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24Signature::recover_shares`] does, or as the parser does.
  pub(crate) fn recover_shares(sigs: &[Self], ids: &[ShareId]) -> Result<Self, Status> {
    let shares = sigs
      .iter()
      .zip(ids)
      .map(|(sig, id)| Ok(Bls24SigShare::new(id.to_pkc(), sig.parse()?)))
      .collect::<Result<Vec<_>, Status>>()?;
    let refs: Vec<_> = shares.iter().collect();
    Ok(Self::new(&Bls24Signature::recover_shares(&refs)?))
  }

  /// Subtracts `other` from the aggregate.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24Signature::sub_insecure`] does, or as the parsers do.
  pub(crate) fn sub_insecure(&self, other: &Self) -> Result<Self, Status> {
    Ok(Self::new(&self.parse()?.sub_insecure(&other.parse()?)?))
  }

  /// Verifies the aggregate of one signature per key in `pks`, each over the
  /// digest at that key's index in `digests`.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24Signature::verify_aggregates_digests`] does, or as the
  /// parsers do.
  pub(crate) fn verify_aggregates_digests(&self, digests: &[[u8; 32]], pks: &[PublicKey]) -> Result<(), Status> {
    let keys = parse_all(pks, PublicKey::parse)?;
    let refs: Vec<_> = keys.iter().collect();
    Ok(self.parse()?.verify_aggregates_digests(digests, &refs)?)
  }

  /// Verifies the aggregate of one signature per key in `pks`, each over the
  /// message at that key's index in `msgs`.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24Signature::verify_aggregates_messages`] does, or as the
  /// parsers do.
  pub(crate) fn verify_aggregates_messages(&self, msgs: &[&[u8]], pks: &[PublicKey]) -> Result<(), Status> {
    let keys = parse_all(pks, PublicKey::parse)?;
    let refs: Vec<_> = keys.iter().collect();
    Ok(self.parse()?.verify_aggregates_messages(msgs, &refs)?)
  }

  /// Verifies the aggregate of one signature per key in `pks`, every one over
  /// `digest`.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24Signature::fast_verify_aggregates_digest`] does, or as
  /// the parsers do.
  pub(crate) fn fast_verify_aggregates_digest(&self, digest: &[u8; 32], pks: &[PublicKey]) -> Result<(), Status> {
    let keys = parse_all(pks, PublicKey::parse)?;
    let refs: Vec<_> = keys.iter().collect();
    Ok(self.parse()?.fast_verify_aggregates_digest(digest, &refs)?)
  }

  /// Verifies the aggregate of one signature per key in `pks`, every one over
  /// `msg`.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24Signature::fast_verify_aggregates_message`] does, or as
  /// the parsers do.
  pub(crate) fn fast_verify_aggregates_message(&self, msg: &[u8], pks: &[PublicKey]) -> Result<(), Status> {
    let keys = parse_all(pks, PublicKey::parse)?;
    let refs: Vec<_> = keys.iter().collect();
    Ok(self.parse()?.fast_verify_aggregates_message(msg, &refs)?)
  }
}
