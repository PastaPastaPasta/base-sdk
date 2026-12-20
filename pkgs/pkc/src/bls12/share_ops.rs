//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Threshold share types and secret-key splitting.

use super::public_ops::Bls12PublicKey;
use super::secret_ops::Bls12SecretKey;
use super::sig_basic::Bls12Signature;
use crate::bls::scheme_ops::BlsScheme;
use crate::bls::BlsError;
use crate::bls::BlsShareId;
use crate::prelude::*;

use dash_types::qtypestr;
#[cfg(feature = "codec")]
use dash_types::type_id::Unencodable;
use rand_core::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop};

use core::fmt::{Debug, Formatter, Result as FmtResult};
use core::hash::{Hash, Hasher};

/// Secret key share for threshold signing.
#[cfg_attr(feature = "codec", derive(Unencodable))]
pub struct Bls12SkShare<S: BlsScheme> {
  id: BlsShareId,
  sk: Bls12SecretKey<S>,
}

impl<S: BlsScheme> Bls12SkShare<S> {
  /// Construct a secret key share from an ID and a secret key.
  pub fn new(id: BlsShareId, sk: Bls12SecretKey<S>) -> Self {
    Self { id, sk }
  }

  /// Participant identifier.
  pub fn id(&self) -> &BlsShareId {
    &self.id
  }

  /// Sign a 32-byte hashed message, yielding a signature share.
  pub fn sign_digest(&self, digest: &[u8; 32]) -> Bls12SigShare<S> {
    Bls12SigShare {
      id: self.id,
      sig: self.sk.sign_digest(digest),
    }
  }

  /// Sign an arbitrary-length message, yielding a signature share.
  pub fn sign_message(&self, msg: &[u8]) -> Bls12SigShare<S> {
    Bls12SigShare {
      id: self.id,
      sig: self.sk.sign_message(msg),
    }
  }

  /// The underlying secret key.
  pub fn secret_key(&self) -> &Bls12SecretKey<S> {
    &self.sk
  }
}

impl<S: BlsScheme> Clone for Bls12SkShare<S> {
  fn clone(&self) -> Self {
    Self {
      id: self.id,
      sk: self.sk.clone(),
    }
  }
}

impl<S: BlsScheme> Debug for Bls12SkShare<S> {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    qtypestr(f, core::any::type_name::<Self>())?;
    write!(f, "(id={:?})", self.id)
  }
}

impl<S: BlsScheme> Zeroize for Bls12SkShare<S> {
  fn zeroize(&mut self) {
    self.sk.zeroize();
  }
}

// The secret key wipes itself on drop, and the id is public.
impl<S: BlsScheme> ZeroizeOnDrop for Bls12SkShare<S> {}

/// Signature share from a threshold participant.
#[cfg_attr(feature = "codec", derive(Unencodable))]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(bound(serialize = "", deserialize = "")))]
pub struct Bls12SigShare<S: BlsScheme> {
  id: BlsShareId,
  sig: Bls12Signature<S>,
}

impl<S: BlsScheme> Bls12SigShare<S> {
  /// Construct a signature share from an ID and a signature.
  pub fn new(id: BlsShareId, sig: Bls12Signature<S>) -> Self {
    Self { id, sig }
  }

  /// Participant identifier.
  pub fn id(&self) -> &BlsShareId {
    &self.id
  }

  /// The underlying signature.
  pub fn signature(&self) -> &Bls12Signature<S> {
    &self.sig
  }
}

impl<S: BlsScheme> Clone for Bls12SigShare<S> {
  fn clone(&self) -> Self {
    Self {
      id: self.id,
      sig: self.sig,
    }
  }
}

impl<S: BlsScheme> Debug for Bls12SigShare<S> {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    qtypestr(f, core::any::type_name::<Self>())?;
    write!(f, "(id={:?})", self.id)
  }
}

impl<S: BlsScheme> PartialEq for Bls12SigShare<S> {
  fn eq(&self, other: &Self) -> bool {
    self.id == other.id && self.sig == other.sig
  }
}

impl<S: BlsScheme> Eq for Bls12SigShare<S> {}

impl<S: BlsScheme> Hash for Bls12SigShare<S> {
  fn hash<H: Hasher>(&self, state: &mut H) {
    self.id.hash(state);
    state.write(&self.sig.to_bytes());
  }
}

/// Public key share from a threshold participant.
#[cfg_attr(feature = "codec", derive(Unencodable))]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(bound(serialize = "", deserialize = "")))]
pub struct Bls12PkShare<S: BlsScheme> {
  id: BlsShareId,
  pk: Bls12PublicKey<S>,
}

impl<S: BlsScheme> Bls12PkShare<S> {
  /// Construct a public key share from an ID and a public key.
  pub fn new(id: BlsShareId, pk: Bls12PublicKey<S>) -> Self {
    Self { id, pk }
  }

  /// Participant identifier.
  pub fn id(&self) -> &BlsShareId {
    &self.id
  }

  /// The underlying public key.
  pub fn public_key(&self) -> &Bls12PublicKey<S> {
    &self.pk
  }
}

impl<S: BlsScheme> Clone for Bls12PkShare<S> {
  fn clone(&self) -> Self {
    Self {
      id: self.id,
      pk: self.pk,
    }
  }
}

impl<S: BlsScheme> Debug for Bls12PkShare<S> {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    qtypestr(f, core::any::type_name::<Self>())?;
    write!(f, "(id={:?})", self.id)
  }
}

impl<S: BlsScheme> PartialEq for Bls12PkShare<S> {
  fn eq(&self, other: &Self) -> bool {
    self.id == other.id && self.pk == other.pk
  }
}

impl<S: BlsScheme> Eq for Bls12PkShare<S> {}

impl<S: BlsScheme> Hash for Bls12PkShare<S> {
  fn hash<H: Hasher>(&self, state: &mut H) {
    self.id.hash(state);
    state.write(&self.pk.to_bytes());
  }
}

impl<S: BlsScheme> Bls12SecretKey<S> {
  /// Split this secret key into shares for the given participant IDs, requiring
  /// `threshold` shares to recover.
  ///
  /// # Errors
  ///
  /// Returns `InvalidThreshold` if `threshold` is below 2, exceeds id count
  /// or no ids are supplied, `ZeroScalar` if any id reduces to zero,
  /// `DuplicateShareId` if two ids collide mod the group order, or
  /// `InvalidSecretKey` if share generation fails.
  pub fn split(
    &self,
    threshold: usize,
    ids: &[BlsShareId],
    rng: &mut impl CryptoRng,
  ) -> Result<Vec<Bls12SkShare<S>>, BlsError> {
    S::split_sk(&self.0, threshold, ids, rng, |id, inner| {
      Bls12SkShare::new(id, Bls12SecretKey::from_inner(inner))
    })
  }

  /// Derive a secret key share by evaluating the master secret polynomial at
  /// the given participant id.
  ///
  /// # Errors
  ///
  /// Returns `InsufficientCoefficients` when fewer than two master keys are
  /// given, `ZeroScalar` on a zero-reducing id, or `InvalidSecretKey`
  /// when the result is not a valid scalar.
  pub fn derive_share(master_sks: &[&Self], id: &BlsShareId) -> Result<Self, BlsError> {
    let inner_refs: Vec<&S::InnerSk> = master_sks.iter().map(|sk| &sk.0).collect();
    S::derive_sk_share(&inner_refs, id).map(Self::from_inner)
  }

  /// Recover the master secret key from threshold secret key shares via
  /// Lagrange interpolation in the scalar field.
  ///
  /// Interpolation does not know the split's threshold, so a short quorum
  /// still yields a key, just not the master. `Ok` alone proves nothing, so
  /// compare the result's public key against a trusted master public key.
  ///
  /// # Errors
  ///
  /// Returns `InsufficientShares` if fewer than 2 shares are provided,
  /// `ZeroScalar`/`DuplicateShareId` on bad ids, or `InvalidSecretKey`
  /// when the recovered scalar is zero.
  pub fn recover_shares(shares: &[&Bls12SkShare<S>]) -> Result<Self, BlsError> {
    let ids: Vec<&BlsShareId> = shares.iter().map(|s| s.id()).collect();
    let sks: Vec<&S::InnerSk> = shares.iter().map(|s| &s.secret_key().0).collect();

    S::recover_sk_shares(&ids, &sks).map(Self::from_inner)
  }
}

impl<S: BlsScheme> Bls12PublicKey<S> {
  /// Derive a public key share by evaluating the master public key polynomial
  /// at the given participant id.
  ///
  /// # Errors
  ///
  /// Returns `InsufficientCoefficients` when fewer than two master keys are
  /// given, `ZeroScalar` on a zero-reducing id, or `InvalidPublicKey`
  /// when a coefficient or the result fails to decode.
  pub fn derive_share(master_pks: &[&Self], id: &BlsShareId) -> Result<Self, BlsError> {
    let inner_refs: Vec<&S::InnerPk> = master_pks.iter().map(|pk| &pk.0).collect();
    S::derive_pk_share(&inner_refs, id).map(Self::from_inner)
  }

  /// Recover the master public key from threshold public key shares via
  /// Lagrange interpolation in G1.
  ///
  /// # Errors
  ///
  /// Returns `InsufficientShares` if fewer than 2 shares are provided,
  /// `ZeroScalar`/`DuplicateShareId` on bad ids, or `InvalidPublicKey`
  /// when a share fails to decode.
  ///
  /// Under Ietf it also returns `InvalidPublicKey` when the shares recover the
  /// identity, which Chia returns encoded as the infinity marker.
  pub fn recover_shares(shares: &[&Bls12PkShare<S>]) -> Result<Self, BlsError> {
    let ids: Vec<&BlsShareId> = shares.iter().map(|s| s.id()).collect();
    let pks: Vec<&S::InnerPk> = shares.iter().map(|s| &s.public_key().0).collect();

    S::recover_pk_shares(&ids, &pks).map(Self::from_inner)
  }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::bls::{BlsScChia, BlsScIetf};
  use crate::bls12::scalar::Fr;
  use crate::tests::bls::{make_id, sequential_ids};
  use crate::tests::bls12::{GROUP_ORDER, MSG_DEADBEEF, RSEED};

  use cfg_if::cfg_if;
  use dash_dev::rng::SeededRng;
  use dash_dev::{arr_from_hex, Corpus, Value};
  use dash_types::Numeric;
  use hex_conservative::DisplayHex;
  use rstest::rstest;

  /// The scalar-field order `r + 1`, congruent to `1` mod `r`.
  fn group_order_plus_one() -> BlsShareId {
    let mut bytes = GROUP_ORDER;
    for b in bytes.iter_mut().rev() {
      let (v, carry) = b.overflowing_add(1);
      *b = v;
      if !carry {
        break;
      }
    }
    BlsShareId::from_lendian(bytes)
  }

  /// A 1-of-n split hands the master key to every participant, so a `threshold`
  /// below 2 is rejected; one above the participant count yields a quorum that
  /// can never sign.
  fn assert_invalid_thresholds_rejected<S: BlsScheme>() {
    let sk = Bls12SecretKey::<S>::from_ikm(&RSEED[0]).unwrap();
    let ids = sequential_ids(5);
    for threshold in [0, 1, ids.len() + 1] {
      assert!(matches!(
        sk.split(threshold, &ids, &mut SeededRng(1)),
        Err(BlsError::InvalidThreshold)
      ));
    }
    assert!(matches!(
      sk.split(2, &[], &mut SeededRng(2)),
      Err(BlsError::InvalidThreshold)
    ));
  }

  #[rstest]
  #[case::chia(assert_invalid_thresholds_rejected::<BlsScChia>)]
  #[case::ietf(assert_invalid_thresholds_rejected::<BlsScIetf>)]
  fn split_rejects_invalid_thresholds(#[case] assertion: fn()) {
    assertion();
  }

  /// An id congruent to zero mod `r` would make the share equal the master key,
  /// so both the zero hash and the group order are rejected.
  fn assert_zero_reducing_id_rejected<S: BlsScheme>() {
    let sk = Bls12SecretKey::<S>::from_ikm(&RSEED[0]).unwrap();

    let zero = BlsShareId::from_lendian([0u8; 32]);
    let ids = [make_id(1), zero];
    assert!(matches!(
      sk.split(2, &ids, &mut SeededRng(3)),
      Err(BlsError::ZeroScalar)
    ));

    let order = BlsShareId::from_lendian(GROUP_ORDER);
    let ids = [make_id(1), order];
    assert!(matches!(
      sk.split(2, &ids, &mut SeededRng(4)),
      Err(BlsError::ZeroScalar)
    ));
  }

  #[rstest]
  #[case::chia(assert_zero_reducing_id_rejected::<BlsScChia>)]
  #[case::ietf(assert_zero_reducing_id_rejected::<BlsScIetf>)]
  fn split_rejects_zero_reducing_ids(#[case] assertion: fn()) {
    assertion();
  }

  /// Two ids congruent mod `r` collide during interpolation, and a raw-byte
  /// duplicate check would miss `1` and `r + 1`.
  fn assert_congruent_ids_rejected<S: BlsScheme>() {
    let sk = Bls12SecretKey::<S>::from_ikm(&RSEED[0]).unwrap();
    let ids = [make_id(1), group_order_plus_one()];
    assert!(matches!(
      sk.split(2, &ids, &mut SeededRng(5)),
      Err(BlsError::DuplicateShareId)
    ));
  }

  #[rstest]
  #[case::chia(assert_congruent_ids_rejected::<BlsScChia>)]
  #[case::ietf(assert_congruent_ids_rejected::<BlsScIetf>)]
  fn split_rejects_congruent_ids(#[case] assertion: fn()) {
    assertion();
  }

  /// The secret and public evaluations are the same polynomial, so a derived
  /// secret share must expose exactly the public share derived from the
  /// verification vector.
  fn assert_sk_share_matches_pk_share<S: BlsScheme>() {
    let master: Vec<Bls12SecretKey<S>> = [&RSEED[0], &RSEED[1], &RSEED[2]]
      .iter()
      .map(|ikm| Bls12SecretKey::<S>::from_ikm(*ikm).unwrap())
      .collect();
    let master_refs: Vec<&Bls12SecretKey<S>> = master.iter().collect();
    let vvec: Vec<Bls12PublicKey<S>> = master.iter().map(Bls12SecretKey::public_key).collect();
    let vvec_refs: Vec<&Bls12PublicKey<S>> = vvec.iter().collect();

    for i in 1..=4u32 {
      let id = make_id(i);
      let sk_share = Bls12SecretKey::<S>::derive_share(&master_refs, &id).unwrap();
      let pk_share = Bls12PublicKey::<S>::derive_share(&vvec_refs, &id).unwrap();
      assert_eq!(sk_share.public_key(), pk_share);
    }

    assert!(matches!(
      Bls12SecretKey::<S>::derive_share(&master_refs[..1], &make_id(1)),
      Err(BlsError::InsufficientCoefficients)
    ));
    assert!(matches!(
      Bls12SecretKey::<S>::derive_share(&master_refs, &BlsShareId::from_lendian([0u8; 32])),
      Err(BlsError::ZeroScalar)
    ));
  }

  #[rstest]
  #[case::chia(assert_sk_share_matches_pk_share::<BlsScChia>)]
  #[case::ietf(assert_sk_share_matches_pk_share::<BlsScIetf>)]
  fn sk_share_matches_pk_share(#[case] assertion: fn()) {
    assertion();
  }

  /// Evaluating the verification-vector polynomial needs at least two
  /// coefficients, so a single master key is rejected.
  fn assert_derive_share_rejects_short_vv<S: BlsScheme>() {
    let pk = Bls12SecretKey::<S>::from_ikm(&RSEED[0]).unwrap().public_key();
    assert!(matches!(
      Bls12PublicKey::<S>::derive_share(&[&pk], &make_id(1)),
      Err(BlsError::InsufficientCoefficients)
    ));
  }

  #[rstest]
  #[case::chia(assert_derive_share_rejects_short_vv::<BlsScChia>)]
  #[case::ietf(assert_derive_share_rejects_short_vv::<BlsScIetf>)]
  fn derive_share_rejects_short_verification_vector(#[case] assertion: fn()) {
    assertion();
  }

  /// Coefficients `pk` and `-pk` cancel at id 1.
  fn derive_cancelling_share<S: BlsScheme>() -> Result<Bls12PublicKey<S>, BlsError> {
    let pk = Bls12SecretKey::<S>::from_ikm(&RSEED[0]).unwrap().public_key();
    let neg = pk.negate().unwrap();
    Bls12PublicKey::<S>::derive_share(&[&pk, &neg], &make_id(1))
  }

  /// Chia returns the identity a share reaches, encoded as the infinity
  /// marker.
  #[rstest]
  fn chia_share_returns_identity() {
    let mut identity = [0u8; 48];
    identity[0] = 0xc0;
    assert_eq!(derive_cancelling_share::<BlsScChia>().unwrap().to_bytes(), identity);
  }

  /// Ietf refuses the identity a share reaches.
  #[rstest]
  fn ietf_share_refuses_identity() {
    assert!(matches!(
      derive_cancelling_share::<BlsScIetf>(),
      Err(BlsError::InvalidPublicKey)
    ));
  }

  /// Public key shares interpolate back to the key they were derived from.
  ///
  /// Compared against the master key itself rather than verified against the
  /// shares, which is what pins interpolation to the right point in G1 rather
  /// than to a self-consistent point.
  fn assert_pk_shares_recover_master<S: BlsScheme>() {
    let sk = Bls12SecretKey::<S>::from_ikm(&RSEED[0]).unwrap();
    let ids = sequential_ids(5);

    let sk_shares = sk.split(3, &ids, &mut SeededRng(6)).unwrap();
    let pk_shares: Vec<Bls12PkShare<S>> = sk_shares
      .iter()
      .map(|s| Bls12PkShare::new(*s.id(), s.secret_key().public_key()))
      .collect();

    // Any threshold-sized subset recovers the master key, and a different
    // subset recovers the same key.
    let first: Vec<&Bls12PkShare<S>> = pk_shares[..3].iter().collect();
    let second: Vec<&Bls12PkShare<S>> = pk_shares[2..].iter().collect();
    assert_eq!(Bls12PublicKey::<S>::recover_shares(&first).unwrap(), sk.public_key());
    assert_eq!(Bls12PublicKey::<S>::recover_shares(&second).unwrap(), sk.public_key());

    // One share is a point, not a polynomial, and two ids that collide mod
    // the group order would invert a zero denominator.
    assert!(matches!(
      Bls12PublicKey::<S>::recover_shares(&first[..1]),
      Err(BlsError::InsufficientShares)
    ));
    assert!(matches!(
      Bls12PublicKey::<S>::recover_shares(&[first[0], first[0]]),
      Err(BlsError::DuplicateShareId)
    ));
  }

  #[rstest]
  #[case::chia(assert_pk_shares_recover_master::<BlsScChia>)]
  #[case::ietf(assert_pk_shares_recover_master::<BlsScIetf>)]
  fn pk_shares_recover_master(#[case] assertion: fn()) {
    assertion();
  }

  /// Secret key shares interpolate back to the key they were split from.
  fn assert_sk_shares_recover_master<S: BlsScheme>() {
    let sk = Bls12SecretKey::<S>::from_ikm(&RSEED[0]).unwrap();
    let ids = sequential_ids(5);

    let shares = sk.split(3, &ids, &mut SeededRng(7)).unwrap();

    // Any threshold-sized subset recovers the master key, and a different
    // subset recovers the same key.
    let first: Vec<&Bls12SkShare<S>> = shares[..3].iter().collect();
    let second: Vec<&Bls12SkShare<S>> = shares[2..].iter().collect();
    assert_eq!(Bls12SecretKey::<S>::recover_shares(&first).unwrap(), sk);
    assert_eq!(Bls12SecretKey::<S>::recover_shares(&second).unwrap(), sk);

    // One share is a point, not a polynomial, and two ids that collide mod
    // the group order would invert a zero denominator.
    assert!(matches!(
      Bls12SecretKey::<S>::recover_shares(&first[..1]),
      Err(BlsError::InsufficientShares)
    ));
    assert!(matches!(
      Bls12SecretKey::<S>::recover_shares(&[first[0], first[0]]),
      Err(BlsError::DuplicateShareId)
    ));
  }

  #[rstest]
  #[case::chia(assert_sk_shares_recover_master::<BlsScChia>)]
  #[case::ietf(assert_sk_shares_recover_master::<BlsScIetf>)]
  fn sk_shares_recover_master(#[case] assertion: fn()) {
    assertion();
  }

  /// Secret key recovery over the reference implementation's shares and ids
  /// yields the master key it recorded, from every recorded subset.
  fn assert_sk_recovery_matches_vectors<S: BlsScheme>(scheme: &str) {
    let f: Value = Corpus::open(env!("CARGO_MANIFEST_DIR"), "bls12_threshold")
      .scope(scheme)
      .into_value();

    for case in f["recover_sk"].as_array().unwrap() {
      let inputs = &case["inputs"];
      let threshold = inputs["t"].as_u64().unwrap() as usize;
      let total = inputs["n"].as_u64().unwrap() as usize;
      let master_sks = inputs["master_sks"].as_array().unwrap();
      assert_eq!(master_sks.len(), threshold);

      for out in case["outputs"].as_array().unwrap() {
        let ids = out["ids"].as_array().unwrap();
        let sk_shares = out["sk_shares"].as_array().unwrap();
        assert_eq!(ids.len(), total);
        assert_eq!(sk_shares.len(), total);

        // Recorded ids are the 32 bytes the curve reads, so they are stored
        // as they are.
        let shares: Vec<Bls12SkShare<S>> = ids
          .iter()
          .zip(sk_shares)
          .map(|(id_hex, sk_hex)| {
            let id = BlsShareId::from_lendian(arr_from_hex(id_hex.as_str().unwrap()));
            let sk = Bls12SecretKey::<S>::from_bytes(&arr_from_hex(sk_hex.as_str().unwrap())).unwrap();
            Bls12SkShare::new(id, sk)
          })
          .collect();

        let master = out["master_sk"].as_str().unwrap();
        assert_eq!(master, master_sks[0].as_str().unwrap());
        for recovery in out["recoveries"].as_array().unwrap() {
          let picked: Vec<&Bls12SkShare<S>> = recovery["recover_ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| &shares[k.as_u64().unwrap() as usize - 1])
            .collect();
          assert!(picked.len() >= threshold);
          let recovered = Bls12SecretKey::<S>::recover_shares(&picked).unwrap();
          assert_eq!(
            recovered.to_bytes().to_lower_hex_string(),
            recovery["recovered_sk"].as_str().unwrap()
          );
          assert_eq!(recovered.to_bytes().to_lower_hex_string(), master);
        }
      }
    }
  }

  #[rstest]
  #[case::chia(assert_sk_recovery_matches_vectors::<BlsScChia>, "chia")]
  #[case::ietf(assert_sk_recovery_matches_vectors::<BlsScIetf>, "ietf")]
  fn sk_recovery_matches_vectors(#[case] assertion: fn(&str), #[case] scheme: &str) {
    assertion(scheme);
  }

  /// Two shares whose Lagrange-weighted sum cancels recover zero, which is
  /// no secret key.
  fn assert_sk_shares_reject_zero<S: BlsScheme>() {
    let (id0, id1) = (make_id(1), make_id(2));
    let x0 = Fr::from_bendian_reduce(id0.as_bytes()).unwrap();
    let x1 = Fr::from_bendian_reduce(id1.as_bytes()).unwrap();

    let a = Fr::from_bendian_reduce(&RSEED[1]).unwrap();
    let b = a * x1 * x0.inverse();

    let share0 = Bls12SkShare::new(id0, Bls12SecretKey::<S>::from_bytes(&a.to_bendian()).unwrap());
    let share1 = Bls12SkShare::new(id1, Bls12SecretKey::<S>::from_bytes(&b.to_bendian()).unwrap());
    assert!(matches!(
      Bls12SecretKey::<S>::recover_shares(&[&share0, &share1]),
      Err(BlsError::InvalidSecretKey)
    ));
  }

  #[rstest]
  #[case::chia(assert_sk_shares_reject_zero::<BlsScChia>)]
  #[case::ietf(assert_sk_shares_reject_zero::<BlsScIetf>)]
  fn sk_shares_reject_zero(#[case] assertion: fn()) {
    assertion();
  }

  /// The two slices are paired, so a length mismatch in either direction is
  /// a fault of its own rather than a short quorum.
  fn assert_sk_mismatched_id_count_rejected<S: BlsScheme>() {
    let sk = Bls12SecretKey::<S>::from_ikm(&RSEED[0]).unwrap();
    let ids = sequential_ids(3);
    let shares = sk.split(2, &ids, &mut SeededRng(8)).unwrap();

    let id_refs: Vec<&BlsShareId> = ids.iter().collect();
    let sk_refs: Vec<&S::InnerSk> = shares.iter().map(|s| &s.secret_key().0).collect();
    assert!(matches!(
      S::recover_sk_shares(&id_refs, &sk_refs[..2]),
      Err(BlsError::CountMismatch)
    ));
    assert!(matches!(
      S::recover_sk_shares(&id_refs[..2], &sk_refs),
      Err(BlsError::CountMismatch)
    ));
  }

  #[rstest]
  #[case::chia(assert_sk_mismatched_id_count_rejected::<BlsScChia>)]
  #[case::ietf(assert_sk_mismatched_id_count_rejected::<BlsScIetf>)]
  fn sk_recover_rejects_mismatched_id_count(#[case] assertion: fn()) {
    assertion();
  }

  /// Two shares whose Lagrange-weighted sum cancels, recovering the identity.
  fn recover_cancelling_pk_shares<S: BlsScheme>() -> Result<Bls12PublicKey<S>, BlsError> {
    let (id0, id1) = (make_id(1), make_id(2));
    let x0 = Fr::from_bendian_reduce(id0.as_bytes()).unwrap();
    let x1 = Fr::from_bendian_reduce(id1.as_bytes()).unwrap();

    let a = Fr::from_bendian_reduce(&RSEED[1]).unwrap();
    let b = a * x1 * x0.inverse();

    let sk0 = Bls12SecretKey::<S>::from_bytes(&a.to_bendian()).unwrap();
    let sk1 = Bls12SecretKey::<S>::from_bytes(&b.to_bendian()).unwrap();

    let share0 = Bls12PkShare::new(id0, sk0.public_key());
    let share1 = Bls12PkShare::new(id1, sk1.public_key());

    assert_ne!(share0.public_key(), share1.public_key());
    Bls12PublicKey::<S>::recover_shares(&[&share0, &share1])
  }

  /// Chia returns the identity that cancelling shares recover, encoded as the
  /// infinity marker.
  #[rstest]
  fn chia_pk_shares_recover_identity() {
    let mut identity = [0u8; 48];
    identity[0] = 0xc0;
    assert_eq!(
      recover_cancelling_pk_shares::<BlsScChia>().unwrap().to_bytes(),
      identity
    );
  }

  /// Ietf refuses the identity that cancelling shares recover.
  #[rstest]
  fn ietf_pk_shares_refuse_identity() {
    assert!(matches!(
      recover_cancelling_pk_shares::<BlsScIetf>(),
      Err(BlsError::InvalidPublicKey)
    ));
  }

  /// Two signature shares over one message whose weighted sum cancels,
  /// recovering the identity.
  fn recover_cancelling_sig_shares<S: BlsScheme>() -> Result<Bls12Signature<S>, BlsError> {
    let (id0, id1) = (make_id(1), make_id(2));
    let x0 = Fr::from_bendian_reduce(id0.as_bytes()).unwrap();
    let x1 = Fr::from_bendian_reduce(id1.as_bytes()).unwrap();

    let a = Fr::from_bendian_reduce(&RSEED[1]).unwrap();
    let b = a * x1 * x0.inverse();

    let sk0 = Bls12SecretKey::<S>::from_bytes(&a.to_bendian()).unwrap();
    let sk1 = Bls12SecretKey::<S>::from_bytes(&b.to_bendian()).unwrap();

    let msg = &MSG_DEADBEEF;
    let share0 = Bls12SigShare::new(id0, sk0.sign_digest(msg));
    let share1 = Bls12SigShare::new(id1, sk1.sign_digest(msg));

    assert_ne!(share0.signature().to_bytes(), share1.signature().to_bytes());
    Bls12Signature::<S>::recover_shares(&[&share0, &share1])
  }

  /// Chia returns the identity that cancelling signature shares recover,
  /// encoded as the infinity marker.
  #[rstest]
  fn chia_sig_shares_recover_identity() {
    let mut identity = [0u8; 96];
    identity[0] = 0xc0;
    assert_eq!(
      recover_cancelling_sig_shares::<BlsScChia>().unwrap().to_bytes(),
      identity
    );
  }

  /// Ietf refuses the identity that cancelling signature shares recover.
  #[rstest]
  fn ietf_sig_shares_refuse_identity() {
    assert!(matches!(
      recover_cancelling_sig_shares::<BlsScIetf>(),
      Err(BlsError::InvalidSignature)
    ));
  }

  /// End-to-end quorum DKG validation against reference vectors, exercising the
  /// full flow: contribute -> verify -> commit -> finalize.
  fn assert_llmq_contribute_vvec<S: BlsScheme>(scheme: &str) {
    let f: Value = Corpus::open(env!("CARGO_MANIFEST_DIR"), "bls12_llmq_100")
      .scope(scheme)
      .into_value();
    let t = f["inputs"]["t"].as_u64().unwrap() as usize;

    for c in f["contribute"].as_array().unwrap() {
      let vvec: Vec<&str> = c["vvec"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
      assert_eq!(vvec.len(), t, "vvec must hold one coefficient per threshold");

      for pk_hex in &vvec {
        assert!(Bls12PublicKey::<S>::from_bytes(&arr_from_hex(pk_hex)).is_ok());
      }
    }
  }

  #[rstest]
  #[case::chia("chia", assert_llmq_contribute_vvec::<BlsScChia>)]
  #[case::ietf("ietf", assert_llmq_contribute_vvec::<BlsScIetf>)]
  fn llmq_contribute_vvec(#[case] scheme: &str, #[case] assertion: fn(&str)) {
    assertion(scheme);
  }

  fn assert_llmq_contribute_sk_shares<S: BlsScheme>(scheme: &str) {
    let f: Value = Corpus::open(env!("CARGO_MANIFEST_DIR"), "bls12_llmq_100")
      .scope(scheme)
      .into_value();
    let n = f["inputs"]["n"].as_u64().unwrap() as usize;

    for c in f["contribute"].as_array().unwrap() {
      let shares = c["sk_shares"].as_array().unwrap();
      assert_eq!(shares.len(), n);
      for s in shares {
        assert!(Bls12SecretKey::<S>::from_bytes(&arr_from_hex(s.as_str().unwrap())).is_ok());
      }
    }
  }

  #[rstest]
  #[case::chia("chia", assert_llmq_contribute_sk_shares::<BlsScChia>)]
  #[case::ietf("ietf", assert_llmq_contribute_sk_shares::<BlsScIetf>)]
  fn llmq_contribute_sk_shares(#[case] scheme: &str, #[case] assertion: fn(&str)) {
    assertion(scheme);
  }

  fn assert_llmq_verify_contributions<S: BlsScheme>(scheme: &str) {
    let f: Value = Corpus::open(env!("CARGO_MANIFEST_DIR"), "bls12_llmq_100")
      .scope(scheme)
      .into_value();
    let member_ids: Vec<String> = f["inputs"]["member_ids"]
      .as_array()
      .unwrap()
      .iter()
      .map(|v| v.as_str().unwrap().to_string())
      .collect();

    for v in f["verify"].as_array().unwrap() {
      let member_idx = v["member_idx"].as_u64().unwrap() as usize;
      let received_vvecs = v["received_vvecs"].as_array().unwrap();
      let received_sks = v["received_sk_contributions"].as_array().unwrap();
      let results = v["verification_results"].as_array().unwrap();

      for (contrib_idx, ((vvec_arr, sk_hex), expected)) in received_vvecs
        .iter()
        .zip(received_sks.iter())
        .zip(results.iter())
        .enumerate()
      {
        let vvec: Vec<Bls12PublicKey<S>> = vvec_arr
          .as_array()
          .unwrap()
          .iter()
          .map(|v| Bls12PublicKey::<S>::from_bytes(&arr_from_hex(v.as_str().unwrap())).unwrap())
          .collect();
        let vvec_refs: Vec<&Bls12PublicKey<S>> = vvec.iter().collect();

        let sk_share = Bls12SecretKey::<S>::from_bytes(&arr_from_hex(sk_hex.as_str().unwrap())).unwrap();
        let pk_from_share = sk_share.public_key();

        let member_id = BlsShareId::from_hex(&member_ids[member_idx]).unwrap();
        let pk_from_vvec = Bls12PublicKey::derive_share(&vvec_refs, &member_id).unwrap();

        let matches = pk_from_share.to_bytes() == pk_from_vvec.to_bytes();
        assert_eq!(
          matches,
          expected.as_bool().unwrap(),
          "verification mismatch for member {} from contributor {}",
          member_idx,
          contrib_idx,
        );
      }
    }
  }

  #[rstest]
  #[case::chia("chia", assert_llmq_verify_contributions::<BlsScChia>)]
  #[case::ietf("ietf", assert_llmq_verify_contributions::<BlsScIetf>)]
  fn llmq_verify_contributions(#[case] scheme: &str, #[case] assertion: fn(&str)) {
    assertion(scheme);
  }

  fn assert_llmq_commit_quorum_key<S: BlsScheme>(scheme: &str) {
    let f: Value = Corpus::open(env!("CARGO_MANIFEST_DIR"), "bls12_llmq_100")
      .scope(scheme)
      .into_value();

    let commits = f["commit"].as_array().unwrap();
    let expected_qpk = commits[0]["quorum_public_key"].as_str().unwrap();

    for c in commits {
      assert_eq!(
        c["quorum_public_key"].as_str().unwrap(),
        expected_qpk,
        "quorum pk disagreement at member {}",
        c["member_idx"],
      );
      let qvvec = c["quorum_vvec"].as_array().unwrap();
      assert_eq!(qvvec[0].as_str().unwrap(), expected_qpk);
    }

    // Reconstruct the quorum pk by aggregating each member's vvec[0].
    let contributions = f["contribute"].as_array().unwrap();
    let member_pks: Vec<Bls12PublicKey<S>> = contributions
      .iter()
      .map(|c| Bls12PublicKey::<S>::from_bytes(&arr_from_hex(c["vvec"][0].as_str().unwrap())).unwrap())
      .collect();
    let pk_refs: Vec<&Bls12PublicKey<S>> = member_pks.iter().collect();
    let agg_pk = Bls12PublicKey::aggregate(&pk_refs).unwrap();
    assert_eq!(agg_pk.to_bytes().to_lower_hex_string(), expected_qpk);
  }

  #[rstest]
  #[case::chia("chia", assert_llmq_commit_quorum_key::<BlsScChia>)]
  #[case::ietf("ietf", assert_llmq_commit_quorum_key::<BlsScIetf>)]
  fn llmq_commit_quorum_key(#[case] scheme: &str, #[case] assertion: fn(&str)) {
    assertion(scheme);
  }

  fn assert_llmq_commit_sk_share<S: BlsScheme>(scheme: &str) {
    let f: Value = Corpus::open(env!("CARGO_MANIFEST_DIR"), "bls12_llmq_100")
      .scope(scheme)
      .into_value();

    // Each member's committed sk_share is the sum of the sk_contributions it
    // received from every contributor.
    for (member_idx, c) in f["commit"].as_array().unwrap().iter().enumerate() {
      let expected_share = c["sk_share"].as_str().unwrap();

      let mut received: Vec<Bls12SecretKey<S>> = Vec::new();
      for contrib in f["contribute"].as_array().unwrap() {
        let sk_hex = contrib["sk_shares"][member_idx].as_str().unwrap();
        received.push(Bls12SecretKey::<S>::from_bytes(&arr_from_hex(sk_hex)).unwrap());
      }

      let refs: Vec<&Bls12SecretKey<S>> = received.iter().collect();
      let agg = Bls12SecretKey::aggregate(&refs).unwrap();
      assert_eq!(
        agg.to_bytes().to_lower_hex_string(),
        expected_share,
        "sk_share mismatch for member {}",
        member_idx,
      );
    }
  }

  #[rstest]
  #[case::chia("chia", assert_llmq_commit_sk_share::<BlsScChia>)]
  #[case::ietf("ietf", assert_llmq_commit_sk_share::<BlsScIetf>)]
  fn llmq_commit_sk_share(#[case] scheme: &str, #[case] assertion: fn(&str)) {
    assertion(scheme);
  }

  fn assert_llmq_commit_sig<S: BlsScheme>(scheme: &str, hash_field: &str, label: &str) {
    let f: Value = Corpus::open(env!("CARGO_MANIFEST_DIR"), "bls12_llmq_100")
      .scope(scheme)
      .into_value();

    for c in f["commit"].as_array().unwrap() {
      let sk_share = Bls12SecretKey::<S>::from_bytes(&arr_from_hex(c["sk_share"].as_str().unwrap())).unwrap();
      let msg: [u8; 32] = arr_from_hex(c[hash_field].as_str().unwrap());

      let sig = sk_share.sign_digest(&msg);
      let pk = sk_share.public_key();
      assert!(
        pk.verify_digest(&msg, &sig).is_ok(),
        "{} failed self-verification at member {}",
        label,
        c["member_idx"],
      );
    }
  }

  #[rstest]
  #[case::chia_member("chia", assert_llmq_commit_sig::<BlsScChia>, "commitment_hash", "member_sig")]
  #[case::chia_quorum("chia", assert_llmq_commit_sig::<BlsScChia>, "quorum_hash", "quorum_sig_share")]
  #[case::ietf_member("ietf", assert_llmq_commit_sig::<BlsScIetf>, "commitment_hash", "member_sig")]
  #[case::ietf_quorum("ietf", assert_llmq_commit_sig::<BlsScIetf>, "quorum_hash", "quorum_sig_share")]
  fn llmq_commit_sig(
    #[case] scheme: &str,
    #[case] assertion: fn(&str, &str, &str),
    #[case] hash_field: &str,
    #[case] label: &str,
  ) {
    assertion(scheme, hash_field, label);
  }

  /// The quorum secret recovered from the signers' shares is the key behind
  /// the reference quorum public key.
  fn assert_llmq_finalize_recover_quorum_sk<S: BlsScheme>(scheme: &str) {
    let f: Value = Corpus::open(env!("CARGO_MANIFEST_DIR"), "bls12_llmq_100")
      .scope(scheme)
      .into_value();
    let fin = &f["finalize"];
    let commits = f["commit"].as_array().unwrap();

    let member_ids: Vec<String> = f["inputs"]["member_ids"]
      .as_array()
      .unwrap()
      .iter()
      .map(|v| v.as_str().unwrap().to_string())
      .collect();

    let sk_shares: Vec<Bls12SkShare<S>> = fin["signer_ids"]
      .as_array()
      .unwrap()
      .iter()
      .map(|sid| {
        let member_id = BlsShareId::from_bendian(arr_from_hex::<32>(sid.as_str().unwrap()));
        let sid_display = member_id.to_string();
        let idx = member_ids.iter().position(|m| *m == sid_display).unwrap();
        let sk = Bls12SecretKey::<S>::from_bytes(&arr_from_hex(commits[idx]["sk_share"].as_str().unwrap())).unwrap();
        Bls12SkShare::new(member_id, sk)
      })
      .collect();

    let share_refs: Vec<&Bls12SkShare<S>> = sk_shares.iter().collect();
    let recovered = Bls12SecretKey::<S>::recover_shares(&share_refs).unwrap();

    let quorum_pk =
      Bls12PublicKey::<S>::from_bytes(&arr_from_hex(commits[0]["quorum_public_key"].as_str().unwrap())).unwrap();
    assert_eq!(recovered.public_key(), quorum_pk);
  }

  #[rstest]
  #[case::chia("chia", assert_llmq_finalize_recover_quorum_sk::<BlsScChia>)]
  #[case::ietf("ietf", assert_llmq_finalize_recover_quorum_sk::<BlsScIetf>)]
  fn llmq_finalize_recover_quorum_sk(#[case] scheme: &str, #[case] assertion: fn(&str)) {
    assertion(scheme);
  }

  fn assert_llmq_finalize_recover_quorum_sig<S: BlsScheme>(scheme: &str) {
    let f: Value = Corpus::open(env!("CARGO_MANIFEST_DIR"), "bls12_llmq_100")
      .scope(scheme)
      .into_value();
    let fin = &f["finalize"];
    let commits = f["commit"].as_array().unwrap();

    let member_ids: Vec<String> = f["inputs"]["member_ids"]
      .as_array()
      .unwrap()
      .iter()
      .map(|v| v.as_str().unwrap().to_string())
      .collect();

    let signer_ids: Vec<String> = fin["signer_ids"]
      .as_array()
      .unwrap()
      .iter()
      .map(|v| v.as_str().unwrap().to_string())
      .collect();

    let quorum_hash: [u8; 32] = arr_from_hex(fin["quorum_hash"].as_str().unwrap());
    let sig_shares: Vec<Bls12SigShare<S>> = signer_ids
      .iter()
      .map(|sid| {
        let member_id = BlsShareId::from_bendian(arr_from_hex::<32>(sid));
        let sid_display = member_id.to_string();
        let idx = member_ids.iter().position(|m| *m == sid_display).unwrap();
        let sk = Bls12SecretKey::<S>::from_bytes(&arr_from_hex(commits[idx]["sk_share"].as_str().unwrap())).unwrap();
        Bls12SkShare::new(member_id, sk).sign_digest(&quorum_hash)
      })
      .collect();

    let share_refs: Vec<&Bls12SigShare<S>> = sig_shares.iter().collect();
    let recovered = Bls12Signature::recover_shares(&share_refs).unwrap();

    let quorum_pk =
      Bls12PublicKey::<S>::from_bytes(&arr_from_hex(commits[0]["quorum_public_key"].as_str().unwrap())).unwrap();
    assert!(
      quorum_pk.verify_digest(&quorum_hash, &recovered).is_ok(),
      "recovered quorum sig failed verification"
    );

    // Cross-check: recovery from all members should match the subset recovery.
    let all_ids: Vec<BlsShareId> = member_ids
      .iter()
      .map(|mid| BlsShareId::from_hex(mid).unwrap())
      .collect();
    let all_shares: Vec<Bls12SigShare<S>> = commits
      .iter()
      .zip(all_ids.iter())
      .map(|(c, id)| {
        let sk = Bls12SecretKey::<S>::from_bytes(&arr_from_hex(c["sk_share"].as_str().unwrap())).unwrap();
        Bls12SkShare::new(*id, sk).sign_digest(&quorum_hash)
      })
      .collect();
    let all_refs: Vec<&Bls12SigShare<S>> = all_shares.iter().collect();
    let recovered_all = Bls12Signature::recover_shares(&all_refs).unwrap();
    assert_eq!(
      recovered.to_bytes(),
      recovered_all.to_bytes(),
      "recovery from subset and full set differ"
    );
  }

  #[rstest]
  #[case::chia("chia", assert_llmq_finalize_recover_quorum_sig::<BlsScChia>)]
  #[case::ietf("ietf", assert_llmq_finalize_recover_quorum_sig::<BlsScIetf>)]
  fn llmq_finalize_recover_quorum_sig(#[case] scheme: &str, #[case] assertion: fn(&str)) {
    assertion(scheme);
  }

  fn assert_llmq_finalize_aggregated_member_sigs<S: BlsScheme>(scheme: &str) {
    let f: Value = Corpus::open(env!("CARGO_MANIFEST_DIR"), "bls12_llmq_100")
      .scope(scheme)
      .into_value();
    let commits = f["commit"].as_array().unwrap();

    // Re-sign the commitment hash with each member's sk_share, then aggregate.
    let commitment_hash: [u8; 32] = arr_from_hex(commits[0]["commitment_hash"].as_str().unwrap());

    let member_sigs: Vec<Bls12Signature<S>> = commits
      .iter()
      .map(|c| {
        let sk = Bls12SecretKey::<S>::from_bytes(&arr_from_hex(c["sk_share"].as_str().unwrap())).unwrap();
        sk.sign_digest(&commitment_hash)
      })
      .collect();
    let sig_refs: Vec<&Bls12Signature<S>> = member_sigs.iter().collect();
    let agg_sig = Bls12Signature::aggregate(&sig_refs).unwrap();

    let member_pks: Vec<Bls12PublicKey<S>> = commits
      .iter()
      .map(|c| {
        let sk = Bls12SecretKey::<S>::from_bytes(&arr_from_hex(c["sk_share"].as_str().unwrap())).unwrap();
        sk.public_key()
      })
      .collect();
    let pk_refs: Vec<&Bls12PublicKey<S>> = member_pks.iter().collect();

    assert!(
      agg_sig
        .fast_verify_aggregates_digest(&commitment_hash, &pk_refs)
        .is_ok(),
      "aggregated member sigs failed fast_verify"
    );
  }

  #[rstest]
  #[case::chia("chia", assert_llmq_finalize_aggregated_member_sigs::<BlsScChia>)]
  #[case::ietf("ietf", assert_llmq_finalize_aggregated_member_sigs::<BlsScIetf>)]
  fn llmq_finalize_aggregated_member_sigs(#[case] scheme: &str, #[case] assertion: fn(&str)) {
    assertion(scheme);
  }

  /// `Hash` wants a `core::hash::Hasher`, which is not the interface the
  /// crate's digests expose and which `no_std` doesn't provide a default for.
  struct TestHasher(u64);

  impl Hasher for TestHasher {
    fn finish(&self) -> u64 {
      self.0
    }

    fn write(&mut self, bytes: &[u8]) {
      for byte in bytes {
        self.0 = (self.0 ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3);
      }
    }
  }

  fn hash_of<T: Hash>(value: &T) -> u64 {
    let mut hasher = TestHasher(0xcbf2_9ce4_8422_2325);
    value.hash(&mut hasher);
    hasher.finish()
  }

  /// Both impls are written out rather than derived, so nothing stops one from
  /// quietly dropping a field. Shares agreeing on id and signature compare and
  /// hash alike; changing either separates them.
  fn assert_share_eq_and_hash<S: BlsScheme>() {
    let sk = Bls12SecretKey::<S>::from_ikm(&RSEED[0]).unwrap();
    let other_sk = Bls12SecretKey::<S>::from_ikm(&RSEED[1]).unwrap();
    let msg = &MSG_DEADBEEF;

    let share = Bls12SkShare::new(make_id(1), sk.clone()).sign_digest(msg);
    let same = Bls12SkShare::new(make_id(1), sk.clone()).sign_digest(msg);

    // One field varies at a time, or a dropped field would hide behind the other
    // still differing.
    let other_id = Bls12SkShare::new(make_id(2), sk).sign_digest(msg);
    let other_sig = Bls12SkShare::new(make_id(1), other_sk).sign_digest(msg);

    assert_eq!(share, same);
    assert_eq!(hash_of(&share), hash_of(&same));

    assert_ne!(share, other_id);
    assert_ne!(hash_of(&share), hash_of(&other_id));

    assert_ne!(share, other_sig);
    assert_ne!(hash_of(&share), hash_of(&other_sig));
  }

  #[rstest]
  #[case::chia(assert_share_eq_and_hash::<BlsScChia>)]
  #[case::ietf(assert_share_eq_and_hash::<BlsScIetf>)]
  fn share_equality_and_hashing(#[case] assertion: fn()) {
    assertion();
  }

  cfg_if! {
    if #[cfg(feature = "serde")] {
      use dash_dev::assert_json_rt;

      fn assert_share_serde_roundtrip<S: BlsScheme>() {
        let sk = Bls12SecretKey::<S>::from_ikm(&RSEED[0]).unwrap();
        assert_json_rt(&Bls12SkShare::new(make_id(1), sk).sign_digest(&MSG_DEADBEEF));
      }

      #[rstest]
      #[case::chia(assert_share_serde_roundtrip::<BlsScChia>)]
      #[case::ietf(assert_share_serde_roundtrip::<BlsScIetf>)]
      fn share_serde_roundtrip(#[case] assertion: fn()) {
        assertion();
      }
    }
  }
}
