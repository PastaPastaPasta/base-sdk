//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! ML-DSA-65 signature.

use super::error::MlDsaError;
use super::sig_bytes::{MlDsaSigBytes, MLDSA_SIG_LEN};

#[cfg(feature = "codec")]
use dash_types::type_id::Unencodable;
use dash_types::{qtypestr, type_cvrt};
use hex_conservative::DisplayHex;
use ml_dsa::{EncodedSignature, MlDsa65, Signature};

use core::fmt::{Debug, Formatter, Result as FmtResult};
use core::hash::{Hash, Hasher};

/// An ML-DSA-65 signature.
#[derive(Clone, PartialEq)]
#[cfg_attr(feature = "codec", derive(Unencodable))]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(into = "MlDsaSigBytes", try_from = "MlDsaSigBytes"))]
pub struct MlDsaSignature(Signature<MlDsa65>);

impl MlDsaSignature {
  pub(super) fn from_inner(inner: Signature<MlDsa65>) -> Self {
    Self(inner)
  }

  pub(super) fn as_inner(&self) -> &Signature<MlDsa65> {
    &self.0
  }

  /// Parses a signature from its encoding.
  ///
  /// # Errors
  ///
  /// Returns `InvalidSignature` when the hints are encoded non-canonically,
  /// or a response coefficient exceeds its bound.
  pub fn from_bytes(bytes: &[u8; MLDSA_SIG_LEN]) -> Result<Self, MlDsaError> {
    Signature::decode(&EncodedSignature::<MlDsa65>::from(*bytes))
      .map(Self)
      .ok_or(MlDsaError::InvalidSignature)
  }

  /// Emits the encoding.
  pub fn to_bytes(&self) -> [u8; MLDSA_SIG_LEN] {
    self.0.encode().into()
  }
}

impl Debug for MlDsaSignature {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    qtypestr(f, core::any::type_name::<Self>())?;
    write!(f, "({})", self.to_bytes().as_hex())
  }
}

impl Eq for MlDsaSignature {}

impl Hash for MlDsaSignature {
  fn hash<H: Hasher>(&self, state: &mut H) {
    self.to_bytes().hash(state);
  }
}

type_cvrt!(From<MlDsaSignature> for MlDsaSigBytes, |sig| {
  Self::from_bytes(sig.to_bytes())
});

type_cvrt!(TryFrom<MlDsaSigBytes> for MlDsaSignature, MlDsaError, |bytes| {
  Self::from_bytes(bytes.as_bytes())
});

type_cvrt!(From<MlDsaSignature> for Signature<MlDsa65>, |sig| {
  sig.0.clone()
});

type_cvrt!(From<Signature<MlDsa65>> for MlDsaSignature, |inner| {
  Self(inner.clone())
});

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::mldsa::{MlDsaCtxStr, MlDsaPublicKey, MlDsaSecretKey, MLDSA_CTX_MAX_LEN};
  use crate::tests::mldsa::*;

  #[cfg(feature = "serde")]
  use dash_dev::assert_json_rt;
  use rstest::rstest;

  #[rstest]
  fn the_signature_round_trips(alice_sig: MlDsaSignature) {
    assert_eq!(MlDsaSignature::from_bytes(&alice_sig.to_bytes()).unwrap(), alice_sig);
    assert_eq!(
      MlDsaSignature::try_from(MlDsaSigBytes::from(alice_sig.clone())).unwrap(),
      alice_sig
    );

    #[cfg(feature = "serde")]
    assert_json_rt(&alice_sig);
  }

  #[rstest]
  fn signature_verifies_under_its_own_key_and_context(
    alice_sk: MlDsaSecretKey,
    alice_pk: MlDsaPublicKey,
    bob_sk: MlDsaSecretKey,
  ) {
    let ctx = MlDsaCtxStr::from_bytes(CTX).unwrap();
    let sig = alice_sk.sign_message(MSG, ctx).unwrap();

    assert_eq!(alice_sk.sign_message(MSG, ctx).unwrap(), sig);
    assert!(alice_pk.verify_message(MSG, ctx, &sig).is_ok());
    assert!(alice_pk.verify_message(b"another message", ctx, &sig).is_err());
    assert!(alice_pk.verify_message(MSG, MlDsaCtxStr::default(), &sig).is_err());
    assert!(bob_sk.public_key().verify_message(MSG, ctx, &sig).is_err());
  }

  #[rstest]
  fn longest_context_signs(alice_sk: MlDsaSecretKey, alice_pk: MlDsaPublicKey) {
    let ctx = MlDsaCtxStr::from_bytes(&[0u8; MLDSA_CTX_MAX_LEN]).unwrap();
    let sig = alice_sk.sign_message(MSG, ctx).unwrap();

    assert!(alice_pk.verify_message(MSG, ctx, &sig).is_ok());
  }

  /// The final byte counts the hints over every polynomial. A count of 255
  /// exceeds the 55 the parameter set allows.
  #[rstest]
  fn malformed_hints_are_refused(alice_sig: MlDsaSignature) {
    let mut bytes = alice_sig.to_bytes();
    bytes[MLDSA_SIG_LEN - 1] = 0xff;

    assert_eq!(MlDsaSignature::from_bytes(&bytes), Err(MlDsaError::InvalidSignature));
  }

  #[rstest]
  fn backend_roundtrip(alice_sig: MlDsaSignature) {
    let inner = Signature::from(&alice_sig);
    assert_eq!(inner.encode().as_slice(), alice_sig.to_bytes());
    assert_eq!(MlDsaSignature::from(inner), alice_sig);
  }
}
