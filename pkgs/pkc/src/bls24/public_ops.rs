//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! BLS24-509 public key.

use super::error::Bls24Error;
#[cfg(feature = "codec")]
use super::public_hash::Bls24PkHash;
use super::sig_ops::Bls24Signature;
use super::{Bls24PkBytes, BLS24_PK_LEN};

use bells::p509::{B24509PublicKey, B24509G2};
#[cfg(feature = "codec")]
use dash_types::{dlgt_codec, type_id::TypeId};
use dash_types::{qtypestr, type_cvrt};
use hex_conservative::DisplayHex;

use core::any::type_name;
use core::fmt::{Debug, Formatter, Result as FmtResult};

/// A BLS24-509 public key (256-byte compressed G2 point).
#[cfg_attr(feature = "codec", derive(TypeId))]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(into = "Bls24PkBytes", try_from = "Bls24PkBytes"))]
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct Bls24PublicKey(pub(crate) B24509PublicKey);

#[cfg(feature = "codec")]
dlgt_codec!(Bls24PublicKey => Bls24PkBytes, Bls24PkHash, Bls24Error, BLS24_PK_LEN);

impl Bls24PublicKey {
  /// Deserialize from 256 bytes.
  ///
  /// # Errors
  ///
  /// Returns `InvalidPublicKey` when the bytes are not a valid point or are
  /// the point at infinity.
  pub fn from_bytes(bytes: &[u8; BLS24_PK_LEN]) -> Result<Self, Bls24Error> {
    let pk = B24509PublicKey::from_bytes(&(*bytes).into()).map_err(|_| Bls24Error::InvalidPublicKey)?;
    Self::try_from(pk.as_point())
  }

  /// Serialize to 256 bytes.
  pub fn to_bytes(&self) -> [u8; BLS24_PK_LEN] {
    self.0.to_bytes().into()
  }

  /// Verify `sig` over a 32-byte hashed message.
  ///
  /// # Errors
  ///
  /// Returns `VerifyFailed` when the pairing check does not hold.
  pub fn verify_digest(&self, digest: &[u8; 32], sig: &Bls24Signature) -> Result<(), Bls24Error> {
    self.verify_message(digest, sig)
  }

  /// Verify `sig` over an arbitrary-length message.
  ///
  /// # Errors
  ///
  /// Returns `VerifyFailed` when the pairing check does not hold.
  pub fn verify_message(&self, msg: &[u8], sig: &Bls24Signature) -> Result<(), Bls24Error> {
    self.0.verify(msg, &sig.0).map_err(|_| Bls24Error::VerifyFailed)
  }
}

impl Debug for Bls24PublicKey {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    qtypestr(f, type_name::<Self>())?;
    write!(f, "({})", self.to_bytes().as_hex())
  }
}

type_cvrt!(From<Bls24PublicKey> for Bls24PkBytes, |pk| {
  Self::from_bytes(pk.to_bytes())
});

type_cvrt!(TryFrom<Bls24PkBytes> for Bls24PublicKey, Bls24Error, |bytes| {
  Self::from_bytes(bytes.as_bytes())
});

type_cvrt!(From<Bls24PublicKey> for B24509G2, |pk| {
  *pk.0.as_point()
});

type_cvrt!(TryFrom<B24509G2> for Bls24PublicKey, Bls24Error, |point| {
  let pk = B24509PublicKey::from(*point);
  pk.validate().map_err(|_| Bls24Error::InvalidPublicKey)?;
  Ok(Self(pk))
});

impl Bls24PkBytes {
  /// Validates the bytes as a public key.
  ///
  /// # Errors
  ///
  /// Returns `InvalidPublicKey` when the bytes are not a valid point.
  pub fn to(&self) -> Result<Bls24PublicKey, Bls24Error> {
    Bls24PublicKey::try_from(self)
  }

  /// Whether the bytes read as a key that re-encodes to them.
  ///
  /// Null bytes pass, so pair with [`is_null`](Self::is_null) to require a key.
  pub fn is_canonical(&self) -> bool {
    self.is_null() || self.to().is_ok()
  }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::bls24::Bls24SecretKey;
  use crate::prelude::*;
  use crate::tests::bls24::SEEDS;

  use rstest::rstest;

  fn public_key() -> Bls24PublicKey {
    Bls24SecretKey::from_ikm(&SEEDS[0]).unwrap().public_key()
  }

  /// The point at infinity has an encoding, which parsing refuses.
  #[rstest]
  fn pk_bytes_parse_iff_finite_point() {
    let pk = public_key();
    let infinity = Bls24PublicKey(B24509PublicKey::from(B24509G2::infinity())).to_bytes();
    for (bytes, expected) in [
      (pk.to_bytes(), Some(pk)),
      (infinity, None),
      ([0xFF; BLS24_PK_LEN], None),
    ] {
      let wrapped = Bls24PkBytes::from_bytes(bytes);
      assert_eq!(wrapped.is_canonical(), expected.is_some());
      assert_eq!(wrapped.to().ok(), expected);
      assert_eq!(
        Bls24PublicKey::from_bytes(&bytes).err(),
        expected.is_none().then_some(Bls24Error::InvalidPublicKey)
      );
    }
    let null = Bls24PkBytes::from_bytes([0; BLS24_PK_LEN]);
    assert!(null.is_canonical());
    assert_eq!(null.to(), Err(Bls24Error::InvalidPublicKey));
  }

  #[rstest]
  fn pk_converts_iff_finite_point() {
    let pk = public_key();
    assert_eq!(Bls24PublicKey::try_from(B24509G2::from(pk)), Ok(pk));
    assert_eq!(
      Bls24PublicKey::try_from(B24509G2::infinity()),
      Err(Bls24Error::InvalidPublicKey)
    );
  }

  #[rstest]
  fn verify_takes_only_the_signed_message_and_key() {
    let sk = Bls24SecretKey::from_ikm(&SEEDS[0]).unwrap();
    let pk = sk.public_key();
    let other = Bls24SecretKey::from_ikm(&SEEDS[1]).unwrap().public_key();
    let digest = [7; 32];
    let sig = sk.sign_digest(&digest);
    assert_eq!(pk.verify_digest(&digest, &sig), Ok(()));
    assert_eq!(pk.verify_message(&digest, &sig), Ok(()));
    assert_eq!(pk.verify_digest(&[8; 32], &sig), Err(Bls24Error::VerifyFailed));
    assert_eq!(other.verify_digest(&digest, &sig), Err(Bls24Error::VerifyFailed));
  }

  #[cfg(feature = "serde")]
  #[rstest]
  fn serde_emits_hex_and_refuses_infinity() {
    use dash_dev::{assert_json_rt, json_rejects, to_json};

    let pk = public_key();
    assert_json_rt(&pk);
    assert_eq!(to_json(&pk), format!("\"{}\"", pk.to_bytes().as_hex()));

    let infinity = Bls24PublicKey(B24509PublicKey::from(B24509G2::infinity()));
    assert!(json_rejects::<Bls24PublicKey>(&to_json(&infinity)));
  }
}
