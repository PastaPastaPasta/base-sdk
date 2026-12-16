//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! SLH-DSA-SHA2-128s public key.

use super::context::SlhDsaCtxStr;
use super::error::SlhDsaError;
use super::public_bytes::{SlhDsaPkBytes, SLHDSA_PK_LEN};
use super::sig_ops::SlhDsaSignature;

#[cfg(feature = "codec")]
use dash_types::type_id::Unencodable;
use dash_types::{qtypestr, type_cvrt};
use hex_conservative::DisplayHex;
use hybrid_array::Array;
use slh_dsa::{Sha2_128s, VerifyingKey};

use core::fmt::{Debug, Formatter, Result as FmtResult};
use core::hash::{Hash, Hasher};

/// An SLH-DSA-SHA2-128s public key.
#[derive(Clone)]
#[cfg_attr(feature = "codec", derive(Unencodable))]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(into = "SlhDsaPkBytes", from = "SlhDsaPkBytes"))]
pub struct SlhDsaPublicKey(VerifyingKey<Sha2_128s>);

impl SlhDsaPublicKey {
  pub(super) fn from_inner(inner: VerifyingKey<Sha2_128s>) -> Self {
    Self(inner)
  }

  /// Parses a key from its encoding. Every encoding is a key.
  pub fn from_bytes(bytes: &[u8; SLHDSA_PK_LEN]) -> Self {
    Self(VerifyingKey::from(Array::from(*bytes)))
  }

  /// Emits the encoding.
  pub fn to_bytes(&self) -> [u8; SLHDSA_PK_LEN] {
    self.0.to_bytes().into()
  }

  /// Verifies a signature over a message under a context string.
  ///
  /// # Errors
  ///
  /// Returns `VerifyFailed` when the signature belongs to another message,
  /// context or key.
  pub fn verify_message(&self, msg: &[u8], ctx: SlhDsaCtxStr<'_>, sig: &SlhDsaSignature) -> Result<(), SlhDsaError> {
    self
      .0
      .try_verify_with_context(msg, ctx.as_bytes(), sig.as_inner())
      .map_err(|_| SlhDsaError::VerifyFailed)
  }
}

impl Debug for SlhDsaPublicKey {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    qtypestr(f, core::any::type_name::<Self>())?;
    write!(f, "({})", self.to_bytes().as_hex())
  }
}

impl Eq for SlhDsaPublicKey {}

impl Hash for SlhDsaPublicKey {
  fn hash<H: Hasher>(&self, state: &mut H) {
    self.to_bytes().hash(state);
  }
}

impl PartialEq for SlhDsaPublicKey {
  fn eq(&self, other: &Self) -> bool {
    self.0 == other.0
  }
}

type_cvrt!(From<SlhDsaPublicKey> for SlhDsaPkBytes, |pk| {
  Self::from_bytes(pk.to_bytes())
});

type_cvrt!(From<SlhDsaPkBytes> for SlhDsaPublicKey, |bytes| {
  Self::from_bytes(bytes.as_bytes())
});

type_cvrt!(From<SlhDsaPublicKey> for VerifyingKey<Sha2_128s>, |pk| {
  pk.0.clone()
});

type_cvrt!(From<VerifyingKey<Sha2_128s>> for SlhDsaPublicKey, |inner| {
  Self(inner.clone())
});

#[cfg(test)]
mod tests {
  use super::*;
  use crate::prelude::*;
  use crate::slhdsa::SLHDSA_SIG_LEN;
  use crate::tests::slhdsa::*;

  #[cfg(feature = "serde")]
  use dash_dev::assert_json_rt;
  use dash_dev::vec_from_hex;
  use rstest::rstest;
  use serde::Deserialize;

  #[derive(Deserialize)]
  struct VerifyCase {
    #[serde(rename = "tcId")]
    tc_id: u32,
    pk: String,
    message: String,
    context: String,
    signature: String,
    #[serde(rename = "testPassed")]
    test_passed: bool,
  }

  /// Signatures of the wrong length are refused by the types, and modified
  /// signatures or messages by verification.
  #[rstest]
  fn acvp_verify() {
    for case in acvp_cases::<VerifyCase>("slhdsa_sha2_128s_verify") {
      let pk =
        <[u8; SLHDSA_PK_LEN]>::try_from(vec_from_hex(&case.pk).as_slice()).map(|pk| SlhDsaPublicKey::from_bytes(&pk));
      let sig = <[u8; SLHDSA_SIG_LEN]>::try_from(vec_from_hex(&case.signature).as_slice())
        .map(|sig| SlhDsaSignature::from_bytes(&sig));
      let ctx = vec_from_hex(&case.context);
      let verified = match (pk, SlhDsaCtxStr::from_bytes(&ctx), sig) {
        (Ok(pk), Ok(ctx), Ok(sig)) => pk.verify_message(&vec_from_hex(&case.message), ctx, &sig).is_ok(),
        _ => false,
      };
      assert_eq!(verified, case.test_passed, "tcId {}", case.tc_id);
    }
  }

  #[rstest]
  fn pk_round_trip(alice_pk: SlhDsaPublicKey) {
    assert_eq!(SlhDsaPublicKey::from_bytes(&alice_pk.to_bytes()), alice_pk);
    assert_eq!(SlhDsaPublicKey::from(SlhDsaPkBytes::from(alice_pk.clone())), alice_pk);

    #[cfg(feature = "serde")]
    assert_json_rt(&alice_pk);
  }

  #[rstest]
  fn backend_roundtrip(alice_pk: SlhDsaPublicKey) {
    let inner = VerifyingKey::from(&alice_pk);
    assert_eq!(inner.to_bytes().as_slice(), alice_pk.to_bytes());
    assert_eq!(SlhDsaPublicKey::from(inner), alice_pk);
  }
}
