//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! HKE v1 of ELIP-0222, the UG instance over secp256k1 and ML-KEM-768.

use super::ug::{Ug, UgGroup, UgKem, UgParams, SS_LEN};
use crate::dh::{EcdsaShared, ECDSA_SHARED_LEN};
use crate::ecdsa::{Compression, EcdsaPublicKey, EcdsaSecretKey};
use crate::mlkem::{MlKemCapsule, MlKemDecapKey, MlKemEncapKey, MLKEM_CAPSULE_LEN, MLKEM_DK_LEN, MLKEM_EK_LEN};
use crate::prelude::*;
use crate::sealed::Sealed;

#[cfg(feature = "codec")]
use dash_types::type_id::Unencodable;
use rand_core::CryptoRng;
use secp256k1::constants::CURVE_ORDER;
use sha2::{Digest, Sha256};
use subtle::{Choice, ConditionallySelectable};
use zeroize::Zeroizing;

/// Tag of `H_blind`, the scalar seed.
const TAG_BLIND: &[u8] = b"ELIP-HKE/v1/blind";

/// Tag of `H_kem-d`, the ML-KEM seed `d`.
const TAG_KEM_D: &[u8] = b"ELIP-HKE/v1/kem-d";

/// Tag of `H_kem-z`, the ML-KEM seed `z`.
const TAG_KEM_Z: &[u8] = b"ELIP-HKE/v1/kem-z";

/// Tag of `H_ecdh`, `ElementToSharedSecret`.
const TAG_ECDH: &[u8] = b"ELIP-HKE/v1/ecdh";

/// Tag of `H_seed`, the combiner's KDF.
const TAG_SEED: &[u8] = b"ELIP-HKE/v1/seed/ML-KEM-768";

/// BIP340 tagged SHA-256 of the concatenation of `parts`.
fn tagged_hash(tag: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; SS_LEN]> {
  let tag_hash = Sha256::digest(tag);
  let mut hash = Sha256::new_with_prefix(tag_hash);
  hash.update(tag_hash);
  for part in parts {
    hash.update(part);
  }
  let mut out = Zeroizing::new([0u8; SS_LEN]);
  hash.finalize_into((&mut *out).into());
  out
}

/// secp256k1, its points in 33-byte compressed SEC1 form.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "codec", derive(Unencodable))]
pub(crate) enum Secp256k1 {}

impl Sealed for Secp256k1 {}

impl UgGroup for Secp256k1 {
  const ELEM_LEN: usize = ECDSA_SHARED_LEN;
  type Scalar = EcdsaSecretKey;
  type Element = EcdsaPublicKey;

  /// `int(seed) mod n`. A 256-bit value is below `2n`, so one subtraction
  /// reduces it.
  fn random_scalar(seed: &[u8]) -> Option<EcdsaSecretKey> {
    let seed = <&[u8; 32]>::try_from(seed).ok()?;
    let mut diff = Zeroizing::new([0u8; 32]);
    let mut borrow = 0u16;
    for i in (0..32).rev() {
      let d = u16::from(seed[i])
        .wrapping_sub(u16::from(CURVE_ORDER[i]))
        .wrapping_sub(borrow);
      diff[i] = d as u8;
      borrow = (d >> 15) & 1;
    }
    let below = Choice::from(borrow as u8);
    let mut scalar = Zeroizing::new([0u8; 32]);
    for i in 0..32 {
      scalar[i] = u8::conditional_select(&diff[i], &seed[i], below);
    }
    EcdsaSecretKey::from_bytes(&scalar, Compression::Compressed).ok()
  }

  fn generate_scalar(rng: &mut impl CryptoRng) -> EcdsaSecretKey {
    EcdsaSecretKey::generate(rng, Compression::Compressed)
  }

  fn exp_base(scalar: &EcdsaSecretKey) -> EcdsaPublicKey {
    scalar.public_key()
  }

  fn exp(element: &EcdsaPublicKey, scalar: &EcdsaSecretKey) -> Zeroizing<Vec<u8>> {
    let shared: EcdsaShared = scalar.dh_exchange(element);
    Zeroizing::new(shared.as_bytes().to_vec())
  }

  fn encode(element: &EcdsaPublicKey) -> Vec<u8> {
    element.to_compressed().to_vec()
  }

  /// Only the compressed form lifts, as `lift` takes it.
  fn decode(bytes: &[u8]) -> Option<EcdsaPublicKey> {
    match bytes {
      [0x02 | 0x03, ..] if bytes.len() == ECDSA_SHARED_LEN => EcdsaPublicKey::from_bytes(bytes).ok(),
      _ => None,
    }
  }
}

/// ML-KEM-768, its decapsulation key seeded by `d || z`.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "codec", derive(Unencodable))]
pub(crate) enum MlKem768 {}

impl Sealed for MlKem768 {}

impl UgKem for MlKem768 {
  const SEED_LEN: usize = MLKEM_DK_LEN;
  const EK_LEN: usize = MLKEM_EK_LEN;
  const CT_LEN: usize = MLKEM_CAPSULE_LEN;
  type DecapKey = MlKemDecapKey;
  type EncapKey = MlKemEncapKey;

  fn derive_key_pair(seed: &[u8]) -> (MlKemDecapKey, MlKemEncapKey) {
    let mut bytes = Zeroizing::new([0u8; MLKEM_DK_LEN]);
    bytes.copy_from_slice(seed);
    let dk = MlKemDecapKey::from_bytes(&bytes);
    let ek = dk.encap_key();
    (dk, ek)
  }

  fn encode_ek(ek: &MlKemEncapKey) -> Vec<u8> {
    ek.to_bytes().to_vec()
  }

  fn decode_ek(bytes: &[u8]) -> Option<MlKemEncapKey> {
    MlKemEncapKey::from_bytes(<&[u8; MLKEM_EK_LEN]>::try_from(bytes).ok()?).ok()
  }

  fn encapsulate(ek: &MlKemEncapKey, rng: &mut impl CryptoRng) -> (Zeroizing<[u8; SS_LEN]>, Vec<u8>) {
    let (shared, capsule) = ek.encapsulate(rng);
    (Zeroizing::new(*shared.as_bytes()), capsule.to_bytes().to_vec())
  }

  fn decapsulate(dk: &MlKemDecapKey, ct: &[u8]) -> Zeroizing<[u8; SS_LEN]> {
    let mut capsule = [0u8; MLKEM_CAPSULE_LEN];
    capsule.copy_from_slice(ct);
    Zeroizing::new(*dk.decapsulate(&MlKemCapsule::from_bytes(capsule)).as_bytes())
  }
}

/// The parameters of HKE v1, BIP340 tagged SHA-256 throughout.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "codec", derive(Unencodable))]
pub(crate) enum ElipHkeV1 {}

impl Sealed for ElipHkeV1 {}

impl UgParams for ElipHkeV1 {
  /// `H_kem-d(msk) || H_kem-z(msk) || H_blind(msk)`.
  fn prg(seed: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(3 * SS_LEN));
    for tag in [TAG_KEM_D, TAG_KEM_Z, TAG_BLIND] {
      // nosemgrep: codec-no-raw-extend
      out.extend_from_slice(&*tagged_hash(tag, &[seed]));
    }
    out
  }

  /// `H_ecdh(cbytes(P))`.
  fn element_to_shared_secret(encoded: &[u8]) -> Zeroizing<[u8; SS_LEN]> {
    tagged_hash(TAG_ECDH, &[encoded])
  }

  /// `H_seed`, whose tag stands in for the empty `Label`.
  fn kdf(parts: &[&[u8]]) -> Zeroizing<[u8; SS_LEN]> {
    tagged_hash(TAG_SEED, parts)
  }
}

/// HKE v1: secp256k1, ML-KEM-768 and ELIP-0222's tagged hashes.
pub(crate) type Hke = Ug<Secp256k1, MlKem768, ElipHkeV1>;
