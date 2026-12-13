//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! BLS24-509 signature.

use super::error::Bls24Error;
use super::{Bls24SigBytes, BLS24_SIG_LEN};

use bells::p509::{B24509Signature, B24509G1};
#[cfg(feature = "codec")]
use dash_num::Hash256;
#[cfg(feature = "codec")]
use dash_types::dlgt_codec;
#[cfg(feature = "codec")]
use dash_types::type_id::TypeId;
use dash_types::{qtypestr, type_cvrt};
use hex_conservative::DisplayHex;

use core::fmt::{Debug, Formatter, Result as FmtResult};

/// A BLS24-509 signature (64-byte compressed G1 point).
#[cfg_attr(feature = "codec", derive(TypeId))]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(into = "Bls24SigBytes", try_from = "Bls24SigBytes"))]
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct Bls24Signature(pub(crate) B24509Signature);

#[cfg(feature = "codec")]
dlgt_codec!(Bls24Signature => Bls24SigBytes, Hash256, Bls24Error, BLS24_SIG_LEN);

impl Bls24Signature {
  /// Deserialize from 64 bytes.
  ///
  /// # Errors
  ///
  /// Returns `InvalidSignature` when the bytes are not a valid point or are
  /// the point at infinity.
  pub fn from_bytes(bytes: &[u8; BLS24_SIG_LEN]) -> Result<Self, Bls24Error> {
    let sig = B24509Signature::from_bytes(&(*bytes).into()).map_err(|_| Bls24Error::InvalidSignature)?;
    Self::try_from(sig.as_point())
  }

  /// Serialize to 64 bytes.
  pub fn to_bytes(&self) -> [u8; BLS24_SIG_LEN] {
    self.0.to_bytes().into()
  }
}

impl Debug for Bls24Signature {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    qtypestr(f, core::any::type_name::<Self>())?;
    write!(f, "({})", self.to_bytes().as_hex())
  }
}

type_cvrt!(From<Bls24Signature> for Bls24SigBytes, |sig| {
  Self::from_bytes(sig.to_bytes())
});

type_cvrt!(TryFrom<Bls24SigBytes> for Bls24Signature, Bls24Error, |bytes| {
  Self::from_bytes(bytes.as_bytes())
});

type_cvrt!(From<Bls24Signature> for B24509G1, |sig| {
  *sig.0.as_point()
});

type_cvrt!(TryFrom<B24509G1> for Bls24Signature, Bls24Error, |point| {
  if point.is_infinity() {
    return Err(Bls24Error::InvalidSignature);
  }
  Ok(Self(B24509Signature::from(*point)))
});

impl Bls24SigBytes {
  /// Validates the bytes as a signature.
  ///
  /// # Errors
  ///
  /// Returns `InvalidSignature` when the bytes are not a valid point.
  pub fn to(&self) -> Result<Bls24Signature, Bls24Error> {
    Bls24Signature::try_from(self)
  }

  /// Whether the bytes read as a signature that re-encodes to them.
  ///
  /// Null bytes pass, so pair with [`is_null`](Self::is_null) to require a
  /// signature.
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

  fn signature() -> Bls24Signature {
    Bls24SecretKey::from_ikm(&SEEDS[0]).unwrap().sign_message(b"msg")
  }

  /// The point at infinity has an encoding, which parsing refuses.
  #[rstest]
  fn sig_bytes_parse_iff_finite_point() {
    let sig = signature();
    let infinity = Bls24Signature(B24509Signature::from(B24509G1::infinity())).to_bytes();
    for (bytes, expected) in [
      (sig.to_bytes(), Some(sig)),
      (infinity, None),
      ([0xFF; BLS24_SIG_LEN], None),
    ] {
      let wrapped = Bls24SigBytes::from_bytes(bytes);
      assert_eq!(wrapped.is_canonical(), expected.is_some());
      assert_eq!(wrapped.to().ok(), expected);
      assert_eq!(
        Bls24Signature::from_bytes(&bytes).err(),
        expected.is_none().then_some(Bls24Error::InvalidSignature)
      );
    }
    let null = Bls24SigBytes::from_bytes([0; BLS24_SIG_LEN]);
    assert!(null.is_canonical());
    assert_eq!(null.to(), Err(Bls24Error::InvalidSignature));
  }

  #[rstest]
  fn sig_converts_iff_finite_point() {
    let sig = signature();
    assert_eq!(Bls24Signature::try_from(B24509G1::from(sig)), Ok(sig));
    assert_eq!(
      Bls24Signature::try_from(B24509G1::infinity()),
      Err(Bls24Error::InvalidSignature)
    );
  }

  #[cfg(feature = "serde")]
  #[rstest]
  fn serde_emits_hex_and_refuses_infinity() {
    use dash_dev::{assert_json_rt, json_rejects, to_json};

    let sig = signature();
    assert_json_rt(&sig);
    assert_eq!(to_json(&sig), format!("\"{}\"", sig.to_bytes().as_hex()));

    let infinity = Bls24Signature(B24509Signature::from(B24509G1::infinity()));
    assert!(json_rejects::<Bls24Signature>(&to_json(&infinity)));
  }
}
