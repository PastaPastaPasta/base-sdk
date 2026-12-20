//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! BLS24-509 threshold share types, splitting and recovery.

use super::public_ops::Bls24PublicKey;
use super::secret_ops::Bls24SecretKey;
use super::sig_ops::Bls24Signature;
use super::stack::wiped;
use crate::bls::BlsError;
use crate::bls::{BlsShareId, BLS_ID_LEN};
use crate::prelude::*;

use bells::p509::{B24509PublicKey, B24509Scalar, B24509SecretKey, B24509Signature, B24509G1, B24509G2};
use bells::util::threshold;
use dash_types::qtypestr;
#[cfg(feature = "codec")]
use dash_types::type_id::Unencodable;
use ff::{Field, PrimeField};
use rand_core::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use core::fmt::{Debug, Formatter, Result as FmtResult};

/// Secret key share for threshold signing.
#[cfg_attr(feature = "codec", derive(Unencodable))]
#[derive(Clone)]
pub struct Bls24SkShare {
  id: BlsShareId,
  sk: Bls24SecretKey,
}

impl Bls24SkShare {
  /// Construct a secret key share from an ID and a secret key.
  pub fn new(id: BlsShareId, sk: Bls24SecretKey) -> Self {
    Self { id, sk }
  }

  /// Participant identifier.
  pub fn id(&self) -> &BlsShareId {
    &self.id
  }

  /// Sign a 32-byte hashed message, yielding a signature share.
  pub fn sign_digest(&self, digest: &[u8; 32]) -> Bls24SigShare {
    Bls24SigShare {
      id: self.id,
      sig: self.sk.sign_digest(digest),
    }
  }

  /// Sign an arbitrary-length message, yielding a signature share.
  pub fn sign_message(&self, msg: &[u8]) -> Bls24SigShare {
    Bls24SigShare {
      id: self.id,
      sig: self.sk.sign_message(msg),
    }
  }

  /// The underlying secret key.
  pub fn secret_key(&self) -> &Bls24SecretKey {
    &self.sk
  }
}

impl Debug for Bls24SkShare {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    qtypestr(f, core::any::type_name::<Self>())?;
    write!(f, "(id={:?})", self.id)
  }
}

impl Zeroize for Bls24SkShare {
  fn zeroize(&mut self) {
    self.sk.zeroize();
  }
}

// The secret key wipes itself on drop, and the id is public.
impl ZeroizeOnDrop for Bls24SkShare {}

/// Signature share from a threshold participant.
#[cfg_attr(feature = "codec", derive(Unencodable))]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[derive(Clone, Eq, Hash, PartialEq)]
pub struct Bls24SigShare {
  id: BlsShareId,
  sig: Bls24Signature,
}

impl Bls24SigShare {
  /// Construct a signature share from an ID and a signature.
  pub fn new(id: BlsShareId, sig: Bls24Signature) -> Self {
    Self { id, sig }
  }

  /// Participant identifier.
  pub fn id(&self) -> &BlsShareId {
    &self.id
  }

  /// The underlying signature.
  pub fn signature(&self) -> &Bls24Signature {
    &self.sig
  }
}

impl Debug for Bls24SigShare {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    qtypestr(f, core::any::type_name::<Self>())?;
    write!(f, "(id={:?})", self.id)
  }
}

/// Public key share from a threshold participant.
#[cfg_attr(feature = "codec", derive(Unencodable))]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[derive(Clone, Eq, Hash, PartialEq)]
pub struct Bls24PkShare {
  id: BlsShareId,
  pk: Bls24PublicKey,
}

impl Bls24PkShare {
  /// Construct a public key share from an ID and a public key.
  pub fn new(id: BlsShareId, pk: Bls24PublicKey) -> Self {
    Self { id, pk }
  }

  /// Participant identifier.
  pub fn id(&self) -> &BlsShareId {
    &self.id
  }

  /// The underlying public key.
  pub fn public_key(&self) -> &Bls24PublicKey {
    &self.pk
  }
}

impl Debug for Bls24PkShare {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    qtypestr(f, core::any::type_name::<Self>())?;
    write!(f, "(id={:?})", self.id)
  }
}

impl Bls24SecretKey {
  /// Split this secret key into shares for the given participant IDs, requiring
  /// `threshold` shares to recover.
  ///
  /// # Errors
  ///
  /// Returns `InvalidThreshold` if `threshold` is below 2, exceeds id count
  /// or no ids are supplied, `ZeroScalar` if any id is zero,
  /// `DuplicateShareId` if two ids are equal, or `InvalidSecretKey` if this
  /// key was zeroized or a share is zero.
  pub fn split(
    &self,
    threshold: usize,
    ids: &[BlsShareId],
    rng: &mut impl CryptoRng,
  ) -> Result<Vec<Bls24SkShare>, BlsError> {
    if threshold < 2 || ids.is_empty() || threshold > ids.len() {
      return Err(BlsError::InvalidThreshold);
    }
    let xs = id_scalars(ids)?;
    wiped(|| {
      let mut coeffs = Zeroizing::new(Vec::with_capacity(threshold));
      coeffs.push(*self.live_scalar()?);
      for _ in 1..threshold {
        coeffs.push(B24509Scalar::random(&mut *rng));
      }
      let mut shares = Vec::with_capacity(ids.len());
      for (id, x) in ids.iter().zip(&xs) {
        shares.push(Bls24SkShare::new(*id, scalar_key(&coeffs, x)?));
      }
      Ok(shares)
    })
  }

  /// Derive a secret key share by evaluating the master secret polynomial at
  /// the given participant id.
  ///
  /// # Errors
  ///
  /// Returns `InsufficientCoefficients` when fewer than two master keys are
  /// given, `ZeroScalar` on the id zero, or `InvalidSecretKey` when a master
  /// key was zeroized or the result is zero.
  pub fn derive_share(master_sks: &[&Self], id: &BlsShareId) -> Result<Self, BlsError> {
    if master_sks.len() < 2 {
      return Err(BlsError::InsufficientCoefficients);
    }
    let x = id_scalar(id)?;
    wiped(|| {
      let mut coeffs = Zeroizing::new(Vec::with_capacity(master_sks.len()));
      for sk in master_sks {
        coeffs.push(*sk.live_scalar()?);
      }
      scalar_key(&coeffs, &x)
    })
  }

  /// Recover the master secret key from threshold secret key shares via
  /// Lagrange interpolation in the scalar field.
  ///
  /// Interpolation does not know the split's threshold, so a short quorum
  /// still yields a key, just not the master. Compare the result's public key
  /// against a trusted master public key.
  ///
  /// # Errors
  ///
  /// Returns `InsufficientShares` if fewer than 2 shares are provided,
  /// `ZeroScalar`/`DuplicateShareId` on bad ids, or `InvalidSecretKey`
  /// when a share's key was zeroized or the recovered scalar is zero.
  pub fn recover_shares(shares: &[&Bls24SkShare]) -> Result<Self, BlsError> {
    if shares.len() < 2 {
      return Err(BlsError::InsufficientShares);
    }
    let ids: Vec<BlsShareId> = shares.iter().map(|share| share.id).collect();
    let xs = id_scalars(&ids)?;
    wiped(|| {
      let mut ys = Zeroizing::new(Vec::with_capacity(shares.len()));
      for share in shares {
        ys.push(*share.sk.live_scalar()?);
      }
      let secret = Zeroizing::new(threshold::interpolate_scalar(&xs, &ys)?);
      B24509SecretKey::from_scalar(&secret).map_err(|_| BlsError::InvalidSecretKey)
    })
    .map(Self)
  }
}

impl Bls24PublicKey {
  /// Derive a public key share by evaluating the master public key polynomial
  /// at the given participant id.
  ///
  /// # Errors
  ///
  /// Returns `InsufficientCoefficients` when fewer than two master keys are
  /// given, `ZeroScalar` on the id zero, or `InvalidPublicKey` when the
  /// result is the point at infinity.
  pub fn derive_share(master_pks: &[&Self], id: &BlsShareId) -> Result<Self, BlsError> {
    if master_pks.len() < 2 {
      return Err(BlsError::InsufficientCoefficients);
    }
    let x = id_scalar(id)?;
    let inner: Vec<&B24509PublicKey> = master_pks.iter().map(|pk| &pk.0).collect();
    B24509PublicKey::derive_share(&inner, &x)
      .map(Self)
      .map_err(|_| BlsError::InvalidPublicKey)
  }

  /// Recover the master public key from threshold public key shares via
  /// Lagrange interpolation in G2.
  ///
  /// # Errors
  ///
  /// Returns `InsufficientShares` if fewer than 2 shares are provided,
  /// `ZeroScalar`/`DuplicateShareId` on bad ids, or `InvalidPublicKey`
  /// when the result is the point at infinity.
  pub fn recover_shares(shares: &[&Bls24PkShare]) -> Result<Self, BlsError> {
    if shares.len() < 2 {
      return Err(BlsError::InsufficientShares);
    }
    let ids: Vec<BlsShareId> = shares.iter().map(|share| share.id).collect();
    let xs = id_scalars(&ids)?;
    let points: Vec<B24509G2> = shares.iter().map(|share| *share.pk.0.as_point()).collect();
    let point = threshold::interpolate(&xs, &points)?;
    if point.is_infinity() {
      return Err(BlsError::InvalidPublicKey);
    }
    Ok(Self(B24509PublicKey::from(point)))
  }
}

impl Bls24Signature {
  /// Derive a signature share by evaluating the master signature polynomial
  /// at the given participant id.
  ///
  /// The share equals the signature the matching secret key share would
  /// make, provided every master signature covers one message.
  ///
  /// # Errors
  ///
  /// Returns `InsufficientCoefficients` when fewer than two master signatures
  /// are given, `ZeroScalar` on the id zero, or `InvalidSignature` when the
  /// result is the point at infinity.
  pub fn derive_share(master_sigs: &[&Self], id: &BlsShareId) -> Result<Self, BlsError> {
    if master_sigs.len() < 2 {
      return Err(BlsError::InsufficientCoefficients);
    }
    let x = id_scalar(id)?;
    let coeffs: Vec<B24509G1> = master_sigs.iter().map(|sig| *sig.0.as_point()).collect();
    Self::try_from(threshold::eval_poly(&coeffs, &x))
  }

  /// Recover a full signature from threshold signature shares via Lagrange
  /// interpolation in G1.
  ///
  /// # Errors
  ///
  /// Returns `InsufficientShares` if fewer than 2 shares are provided,
  /// `ZeroScalar`/`DuplicateShareId` on bad ids, or `InvalidSignature`
  /// when the result is the point at infinity.
  pub fn recover_shares(shares: &[&Bls24SigShare]) -> Result<Self, BlsError> {
    if shares.len() < 2 {
      return Err(BlsError::InsufficientShares);
    }
    let ids: Vec<BlsShareId> = shares.iter().map(|share| share.id).collect();
    let xs = id_scalars(&ids)?;
    let pairs: Vec<(B24509Scalar, B24509Signature)> =
      xs.into_iter().zip(shares.iter().map(|share| share.sig.0)).collect();
    B24509Signature::recover(&pairs)
      .map(Self)
      .map_err(|_| BlsError::InvalidSignature)
  }
}

/// The key of the polynomial of `coeffs`, lowest first, at `x`.
///
/// Its products stay on the stack, so callers run it under [`wiped`].
///
/// # Errors
///
/// Returns `InvalidSecretKey` when the value is zero.
fn scalar_key(coeffs: &[B24509Scalar], x: &B24509Scalar) -> Result<Bls24SecretKey, BlsError> {
  B24509SecretKey::from_scalar(&Zeroizing::new(threshold::eval_poly_scalar(coeffs, x)))
    .map(Bls24SecretKey)
    .map_err(|_| BlsError::InvalidSecretKey)
}

/// The scalar of a participant id, its bytes read as a big-endian integer,
/// which is below the group order.
///
/// # Errors
///
/// Returns `ZeroScalar` for the id zero.
fn id_scalar(id: &BlsShareId) -> Result<B24509Scalar, BlsError> {
  let mut repr = <B24509Scalar as PrimeField>::Repr::default();
  let len = repr.as_ref().len();
  repr.as_mut()[len - BLS_ID_LEN..].copy_from_slice(id.as_bytes());
  let scalar: Option<B24509Scalar> = B24509Scalar::from_repr(repr).into();
  scalar.filter(|x| !bool::from(x.is_zero())).ok_or(BlsError::ZeroScalar)
}

/// The scalars of participant ids, refusing zero and repeated ids.
///
/// # Errors
///
/// Returns `ZeroScalar` for the id zero and `DuplicateShareId` for a
/// repeated id.
fn id_scalars(ids: &[BlsShareId]) -> Result<Vec<B24509Scalar>, BlsError> {
  let xs = ids.iter().map(id_scalar).collect::<Result<Vec<_>, _>>()?;
  threshold::check_ids(&xs)?;
  Ok(xs)
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::bls24::BLS24_SK_LEN;
  use crate::tests::bls::make_id;
  use crate::tests::bls24::{nested_rows, small_scalar, SEEDS};

  use dash_dev::rng::{ReplayRng, SeededRng};
  use dash_dev::{arr_from_hex, vec_from_hex};
  use dash_types::Numeric;
  use rstest::rstest;
  use serde::Deserialize;
  use zeroize::Zeroize;

  fn ids(n: u32) -> Vec<BlsShareId> {
    (1..=n).map(make_id).collect()
  }

  fn master() -> Vec<Bls24SecretKey> {
    SEEDS
      .iter()
      .map(|seed| Bls24SecretKey::from_ikm(seed).unwrap())
      .collect()
  }

  /// Any `threshold` shares of a split recover the key, its public key and
  /// its signature, and fewer recover another key.
  #[rstest]
  fn split_recovers() {
    let sk = Bls24SecretKey::from_ikm(&SEEDS[0]).unwrap();
    let shares = sk.split(3, &ids(5), &mut SeededRng(1)).unwrap();
    let pk_shares: Vec<_> = shares
      .iter()
      .map(|share| Bls24PkShare::new(*share.id(), share.secret_key().public_key()))
      .collect();
    let sig_shares: Vec<_> = shares.iter().map(|share| share.sign_message(b"msg")).collect();
    let digest_shares: Vec<_> = shares.iter().map(|share| share.sign_digest(&[7; 32])).collect();
    for picked in [[0, 1, 2], [4, 2, 0], [1, 3, 4]] {
      let sks: Vec<_> = picked.iter().map(|&i| &shares[i]).collect();
      let pks: Vec<_> = picked.iter().map(|&i| &pk_shares[i]).collect();
      let sigs: Vec<_> = picked.iter().map(|&i| &sig_shares[i]).collect();
      let digests: Vec<_> = picked.iter().map(|&i| &digest_shares[i]).collect();
      assert_eq!(Bls24SecretKey::recover_shares(&sks).unwrap(), sk);
      assert_eq!(Bls24PublicKey::recover_shares(&pks), Ok(sk.public_key()));
      assert_eq!(Bls24Signature::recover_shares(&sigs), Ok(sk.sign_message(b"msg")));
      assert_eq!(Bls24Signature::recover_shares(&digests), Ok(sk.sign_digest(&[7; 32])));
    }
    assert_ne!(Bls24SecretKey::recover_shares(&[&shares[0], &shares[1]]).unwrap(), sk);
  }

  /// Each coefficient reads a wide draw, so a change in its last random byte
  /// moves every share.
  #[rstest]
  fn split_draws_coefficients_from_the_whole_field() {
    let sk = Bls24SecretKey::from_ikm(&SEEDS[0]).unwrap();
    let mut draw = [7; BLS24_SK_LEN + 16];
    let first = sk.split(2, &ids(2), &mut ReplayRng(&draw)).unwrap();
    draw[BLS24_SK_LEN + 15] ^= 1;
    let second = sk.split(2, &ids(2), &mut ReplayRng(&draw)).unwrap();
    for (a, b) in first.iter().zip(&second) {
      assert_ne!(a.secret_key(), b.secret_key());
    }
  }

  /// A threshold below two hands out the key, and one above the id count
  /// can never sign.
  #[rstest]
  fn split_refuses_bad_thresholds_and_ids() {
    let sk = Bls24SecretKey::from_ikm(&SEEDS[0]).unwrap();
    let rng = &mut SeededRng(2);
    for threshold in [0, 1, 6] {
      assert_eq!(
        sk.split(threshold, &ids(5), rng).err(),
        Some(BlsError::InvalidThreshold)
      );
    }
    assert_eq!(sk.split(2, &[], rng).err(), Some(BlsError::InvalidThreshold));
    assert_eq!(
      sk.split(2, &[make_id(1), make_id(0)], rng).err(),
      Some(BlsError::ZeroScalar)
    );
    assert_eq!(
      sk.split(2, &[make_id(1), make_id(1)], rng).err(),
      Some(BlsError::DuplicateShareId)
    );
    assert_eq!(sk.split(2, &ids(2), rng).map(|shares| shares.len()), Ok(2));
  }

  /// Secret, public and signature derivation evaluate one polynomial, whose
  /// constant term is the first master key.
  #[rstest]
  fn derived_shares_agree() {
    let master = master();
    let master_refs: Vec<_> = master.iter().collect();
    let vvec: Vec<_> = master.iter().map(Bls24SecretKey::public_key).collect();
    let vvec_refs: Vec<_> = vvec.iter().collect();
    let sigs: Vec<_> = master.iter().map(|sk| sk.sign_message(b"msg")).collect();
    let sig_refs: Vec<_> = sigs.iter().collect();
    let shares: Vec<_> = ids(3)
      .into_iter()
      .map(|id| Bls24SkShare::new(id, Bls24SecretKey::derive_share(&master_refs, &id).unwrap()))
      .collect();
    for share in &shares {
      assert_eq!(
        Bls24PublicKey::derive_share(&vvec_refs, share.id()),
        Ok(share.secret_key().public_key())
      );
      assert_eq!(
        Bls24Signature::derive_share(&sig_refs, share.id()),
        Ok(share.secret_key().sign_message(b"msg"))
      );
    }
    assert_eq!(
      Bls24SecretKey::recover_shares(&shares.iter().collect::<Vec<_>>()).unwrap(),
      master[0]
    );
  }

  #[rstest]
  fn derive_share_refuses_short_polynomials_and_zero_ids() {
    let master = master();
    let master_refs: Vec<_> = master.iter().collect();
    let vvec: Vec<_> = master.iter().map(Bls24SecretKey::public_key).collect();
    let vvec_refs: Vec<_> = vvec.iter().collect();
    let sigs: Vec<_> = master.iter().map(|sk| sk.sign_message(b"msg")).collect();
    let sig_refs: Vec<_> = sigs.iter().collect();
    assert_eq!(
      Bls24Signature::derive_share(&sig_refs[..1], &make_id(1)),
      Err(BlsError::InsufficientCoefficients)
    );
    assert_eq!(
      Bls24Signature::derive_share(&sig_refs, &make_id(0)),
      Err(BlsError::ZeroScalar)
    );
    assert_eq!(
      Bls24SecretKey::derive_share(&master_refs[..1], &make_id(1)).err(),
      Some(BlsError::InsufficientCoefficients)
    );
    assert_eq!(
      Bls24PublicKey::derive_share(&vvec_refs[..1], &make_id(1)),
      Err(BlsError::InsufficientCoefficients)
    );
    assert_eq!(
      Bls24SecretKey::derive_share(&master_refs, &make_id(0)).err(),
      Some(BlsError::ZeroScalar)
    );
    assert_eq!(
      Bls24PublicKey::derive_share(&vvec_refs, &make_id(0)),
      Err(BlsError::ZeroScalar)
    );
  }

  /// A zeroized key neither splits, serves as a master key nor recovers as a
  /// share.
  #[rstest]
  fn zeroized_keys_are_refused() {
    let [live, mut zeroized, _] = SEEDS.map(|seed| Bls24SecretKey::from_ikm(&seed).unwrap());
    let (id, rng) = (make_id(1), &mut SeededRng(3));
    let recover = |zeroized: &Bls24SecretKey| {
      let shares = [
        Bls24SkShare::new(id, live.clone()),
        Bls24SkShare::new(make_id(2), zeroized.clone()),
      ];
      Bls24SecretKey::recover_shares(&[&shares[0], &shares[1]])
    };
    assert!(zeroized.split(2, &ids(2), rng).is_ok());
    assert!(Bls24SecretKey::derive_share(&[&live, &zeroized], &id).is_ok());
    assert!(recover(&zeroized).is_ok());
    zeroized.zeroize();
    assert_eq!(recover(&zeroized).err(), Some(BlsError::InvalidSecretKey));
    assert_eq!(zeroized.split(2, &ids(2), rng).err(), Some(BlsError::InvalidSecretKey));
    for master in [[&live, &zeroized], [&zeroized, &live]] {
      assert_eq!(
        Bls24SecretKey::derive_share(&master, &id).err(),
        Some(BlsError::InvalidSecretKey)
      );
    }
  }

  /// Coefficients `k` and `-k` cancel at id 1, which is no key or
  /// signature.
  #[rstest]
  fn derive_share_refuses_the_point_at_infinity() {
    let sk = Bls24SecretKey::from_ikm(&SEEDS[0]).unwrap();
    let neg = sk.negate().unwrap();
    let (pk, neg_pk) = (sk.public_key(), neg.public_key());
    let (sig, neg_sig) = (sk.sign_message(b"msg"), neg.sign_message(b"msg"));
    assert_eq!(
      Bls24SecretKey::derive_share(&[&sk, &neg], &make_id(1)).err(),
      Some(BlsError::InvalidSecretKey)
    );
    assert_eq!(
      Bls24PublicKey::derive_share(&[&pk, &neg_pk], &make_id(1)),
      Err(BlsError::InvalidPublicKey)
    );
    assert_eq!(
      Bls24Signature::derive_share(&[&sig, &neg_sig], &make_id(1)),
      Err(BlsError::InvalidSignature)
    );
  }

  /// Shares print their id only, so no secret share reaches a log.
  #[rstest]
  fn shares_print_only_their_id() {
    let sk = Bls24SecretKey::from_ikm(&SEEDS[0]).unwrap();
    let id = make_id(1);
    let printed = [
      format!("{:?}", Bls24SkShare::new(id, sk.clone())),
      format!("{:?}", Bls24PkShare::new(id, sk.public_key())),
      format!("{:?}", Bls24SigShare::new(id, sk.sign_message(b"msg"))),
    ];
    for (text, name) in printed.iter().zip(["Bls24SkShare", "Bls24PkShare", "Bls24SigShare"]) {
      assert_eq!(*text, format!("{name}(id={id:?})"));
    }
  }

  /// Shares of `x * k` recover the zero scalar at id zero, which is no key or
  /// signature.
  #[rstest]
  fn recover_refuses_a_zero_secret() {
    let sk = Bls24SecretKey::from_ikm(&SEEDS[0]).unwrap();
    let twice = sk.mul_tweak(&small_scalar(2)).unwrap();
    let (one, two) = (make_id(1), make_id(2));
    let sks = [
      Bls24SkShare::new(one, sk.clone()),
      Bls24SkShare::new(two, twice.clone()),
    ];
    let pks = [
      Bls24PkShare::new(one, sk.public_key()),
      Bls24PkShare::new(two, twice.public_key()),
    ];
    let sigs = [
      Bls24SigShare::new(one, sk.sign_message(b"msg")),
      Bls24SigShare::new(two, twice.sign_message(b"msg")),
    ];
    assert_eq!(
      Bls24SecretKey::recover_shares(&[&sks[0], &sks[1]]).err(),
      Some(BlsError::InvalidSecretKey)
    );
    assert_eq!(
      Bls24PublicKey::recover_shares(&[&pks[0], &pks[1]]),
      Err(BlsError::InvalidPublicKey)
    );
    assert_eq!(
      Bls24Signature::recover_shares(&[&sigs[0], &sigs[1]]),
      Err(BlsError::InvalidSignature)
    );
  }

  /// Recovery needs two shares under distinct nonzero ids.
  #[rstest]
  fn recover_refuses_short_and_bad_ids() {
    let sk = Bls24SecretKey::from_ikm(&SEEDS[0]).unwrap();
    let pk = sk.public_key();
    let sig = sk.sign_message(b"msg");
    for (ids, expected) in [
      (&[make_id(1)][..], BlsError::InsufficientShares),
      (&[make_id(1), make_id(1)][..], BlsError::DuplicateShareId),
      (&[make_id(1), make_id(0)][..], BlsError::ZeroScalar),
    ] {
      let sks: Vec<_> = ids.iter().map(|id| Bls24SkShare::new(*id, sk.clone())).collect();
      let pks: Vec<_> = ids.iter().map(|id| Bls24PkShare::new(*id, pk)).collect();
      let sigs: Vec<_> = ids.iter().map(|id| Bls24SigShare::new(*id, sig)).collect();
      assert_eq!(
        Bls24SecretKey::recover_shares(&sks.iter().collect::<Vec<_>>()).err(),
        Some(expected)
      );
      assert_eq!(
        Bls24PublicKey::recover_shares(&pks.iter().collect::<Vec<_>>()),
        Err(expected)
      );
      assert_eq!(
        Bls24Signature::recover_shares(&sigs.iter().collect::<Vec<_>>()),
        Err(expected)
      );
    }
  }

  #[derive(Deserialize)]
  struct ThresholdVector {
    msg: String,
    ids: Vec<String>,
    master_sks: Vec<String>,
    master_pks: Vec<String>,
    sk_shares: Vec<String>,
    pk_shares: Vec<String>,
    sig_shares: Vec<String>,
    sig: String,
  }

  /// The participant id of a scalar in big-endian hex, if the scalar fits
  /// the 32 bytes of an id.
  fn share_id(hex: &str) -> Option<BlsShareId> {
    let bytes = vec_from_hex(hex);
    let (high, low) = bytes.split_at(bytes.len() - BLS_ID_LEN);
    high
      .iter()
      .all(|&byte| byte == 0)
      .then(|| BlsShareId::from_lendian(low.try_into().unwrap()))
  }

  /// Shares of keys and signatures against SageMath, by threshold and count,
  /// and what they recover. A scalar wider than an id names no participant, so
  /// its share only signs, and the remaining shares still reach the threshold.
  #[rstest]
  fn recovery_matches_vectors() {
    let read_sk = |hex: &String| Bls24SecretKey::from_bytes(&arr_from_hex(hex)).unwrap();
    let read_pk = |hex: &String| Bls24PublicKey::from_bytes(&arr_from_hex(hex)).unwrap();
    let read_sig = |hex: &String| Bls24Signature::from_bytes(&arr_from_hex(hex)).unwrap();
    for (threshold, count, v) in nested_rows::<ThresholdVector>("threshold") {
      let case = format!("{threshold} of {count}");
      let (threshold, count): (usize, usize) = (threshold.parse().unwrap(), count.parse().unwrap());
      assert_eq!([&v.master_sks, &v.master_pks].map(Vec::len), [threshold; 2], "{case}");
      let shares = [&v.ids, &v.sk_shares, &v.pk_shares, &v.sig_shares];
      assert_eq!(shares.map(Vec::len), [count; 4], "{case}");

      let msg = vec_from_hex(&v.msg);
      let master_sks: Vec<Bls24SecretKey> = v.master_sks.iter().map(read_sk).collect();
      let master_pks: Vec<Bls24PublicKey> = v.master_pks.iter().map(read_pk).collect();
      let master_sigs: Vec<Bls24Signature> = master_sks.iter().map(|sk| sk.sign_message(&msg)).collect();
      let master_sks: Vec<&Bls24SecretKey> = master_sks.iter().collect();
      let master_pks: Vec<&Bls24PublicKey> = master_pks.iter().collect();
      let master_sigs: Vec<&Bls24Signature> = master_sigs.iter().collect();

      let (mut sk_shares, mut pk_shares, mut sig_shares) = (Vec::new(), Vec::new(), Vec::new());
      for (i, id) in v.ids.iter().enumerate() {
        let sk = read_sk(&v.sk_shares[i]);
        let (pk, sig) = (read_pk(&v.pk_shares[i]), read_sig(&v.sig_shares[i]));
        assert_eq!(sk.public_key(), pk, "{case}");
        assert_eq!(sk.sign_message(&msg), sig, "{case}");
        assert_eq!(pk.verify_message(&msg, &sig), Ok(()), "{case}");
        let Some(id) = share_id(id) else { continue };
        assert_eq!(Bls24SecretKey::derive_share(&master_sks, &id).unwrap(), sk, "{case}");
        assert_eq!(Bls24PublicKey::derive_share(&master_pks, &id), Ok(pk), "{case}");
        assert_eq!(Bls24Signature::derive_share(&master_sigs, &id), Ok(sig), "{case}");
        sk_shares.push(Bls24SkShare::new(id, sk));
        pk_shares.push(Bls24PkShare::new(id, pk));
        sig_shares.push(Bls24SigShare::new(id, sig));
      }
      assert!(pk_shares.len() >= threshold, "{case}");

      let sk_shares: Vec<&Bls24SkShare> = sk_shares.iter().collect();
      let pk_shares: Vec<&Bls24PkShare> = pk_shares.iter().collect();
      let sig_shares: Vec<&Bls24SigShare> = sig_shares.iter().collect();
      assert_eq!(
        Bls24SecretKey::recover_shares(&sk_shares).unwrap(),
        *master_sks[0],
        "{case}"
      );
      assert_eq!(Bls24PublicKey::recover_shares(&pk_shares), Ok(*master_pks[0]), "{case}");
      assert_eq!(
        Bls24Signature::recover_shares(&sig_shares),
        Ok(read_sig(&v.sig)),
        "{case}"
      );
    }
  }
}
