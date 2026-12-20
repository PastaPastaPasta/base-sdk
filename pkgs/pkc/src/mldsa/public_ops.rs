//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! ML-DSA-65 public key.

use super::context::MlDsaCtxStr;
use super::error::MlDsaError;
use super::public_bytes::{MlDsaPkBytes, MLDSA_PK_LEN};
use super::sig_ops::MlDsaSignature;

#[cfg(feature = "codec")]
use dash_types::type_id::Unencodable;
use dash_types::{qtypestr, type_cvrt};
use hex_conservative::DisplayHex;
use ml_dsa::{EncodedVerifyingKey, MlDsa65, VerifyingKey};

use core::fmt::{Debug, Formatter, Result as FmtResult};
use core::hash::{Hash, Hasher};

/// An ML-DSA-65 public key.
#[derive(Clone)]
#[cfg_attr(feature = "codec", derive(Unencodable))]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(into = "MlDsaPkBytes", from = "MlDsaPkBytes"))]
pub struct MlDsaPublicKey(VerifyingKey<MlDsa65>);

impl MlDsaPublicKey {
  pub(super) fn from_inner(inner: VerifyingKey<MlDsa65>) -> Self {
    Self(inner)
  }

  /// Parses a key from its encoding. Every encoding is a key.
  pub fn from_bytes(bytes: &[u8; MLDSA_PK_LEN]) -> Self {
    Self(VerifyingKey::decode(&EncodedVerifyingKey::<MlDsa65>::from(*bytes)))
  }

  /// Emits the encoding.
  pub fn to_bytes(&self) -> [u8; MLDSA_PK_LEN] {
    self.0.encode().into()
  }

  /// Verifies a signature over a message under a context string.
  ///
  /// # Errors
  ///
  /// Returns `VerifyFailed` when the signature belongs to another message,
  /// context or key.
  pub fn verify_message(&self, msg: &[u8], ctx: MlDsaCtxStr<'_>, sig: &MlDsaSignature) -> Result<(), MlDsaError> {
    if !self.0.verify_with_context(msg, ctx.as_bytes(), sig.as_inner()) {
      return Err(MlDsaError::VerifyFailed);
    }
    Ok(())
  }
}

impl Debug for MlDsaPublicKey {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    qtypestr(f, core::any::type_name::<Self>())?;
    write!(f, "({})", self.to_bytes().as_hex())
  }
}

impl Eq for MlDsaPublicKey {}

impl Hash for MlDsaPublicKey {
  fn hash<H: Hasher>(&self, state: &mut H) {
    self.to_bytes().hash(state);
  }
}

impl PartialEq for MlDsaPublicKey {
  fn eq(&self, other: &Self) -> bool {
    self.0 == other.0
  }
}

type_cvrt!(From<MlDsaPublicKey> for MlDsaPkBytes, |pk| {
  Self::from_bytes(pk.to_bytes())
});

type_cvrt!(From<MlDsaPkBytes> for MlDsaPublicKey, |bytes| {
  Self::from_bytes(bytes.as_bytes())
});

type_cvrt!(From<MlDsaPublicKey> for VerifyingKey<MlDsa65>, |pk| {
  pk.0.clone()
});

type_cvrt!(From<VerifyingKey<MlDsa65>> for MlDsaPublicKey, |inner| {
  Self(inner.clone())
});

#[cfg(test)]
mod tests {
  use super::*;
  use crate::mldsa::MLDSA_SIG_LEN;
  use crate::prelude::*;
  use crate::tests::mldsa::*;

  #[cfg(feature = "serde")]
  use dash_dev::assert_json_rt;
  use dash_dev::{vec_from_hex, Corpus, WycheExpected};
  use rstest::rstest;
  use serde::Deserialize;

  #[derive(Deserialize)]
  struct Group {
    #[serde(rename = "publicKey")]
    pk: String,
    tests: Vec<VerifyCase>,
  }

  #[derive(Deserialize)]
  struct VerifyCase {
    #[serde(rename = "tcId")]
    tc_id: u32,
    msg: String,
    ctx: Option<String>,
    sig: String,
    result: WycheExpected,
  }

  /// Keys and signatures of the wrong length are refused by the types, and
  /// signatures with malformed hints or an oversized response by the parse.
  /// Overlong contexts are refused by `MlDsaCtxStr`.
  #[rstest]
  fn wycheproof_verify() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "mldsa_65_verify");
    for group in corpus.vectors::<Group>("testGroups") {
      let pk =
        <[u8; MLDSA_PK_LEN]>::try_from(vec_from_hex(&group.pk).as_slice()).map(|pk| MlDsaPublicKey::from_bytes(&pk));
      for case in group.tests {
        let sig = <[u8; MLDSA_SIG_LEN]>::try_from(vec_from_hex(&case.sig).as_slice())
          .ok()
          .and_then(|sig| MlDsaSignature::from_bytes(&sig).ok());
        let ctx = vec_from_hex(case.ctx.as_deref().unwrap_or(""));
        let verified = match (&pk, MlDsaCtxStr::from_bytes(&ctx), sig) {
          (Ok(pk), Ok(ctx), Some(sig)) => pk.verify_message(&vec_from_hex(&case.msg), ctx, &sig).is_ok(),
          _ => false,
        };
        assert_eq!(verified, case.result == WycheExpected::Valid, "tcId {}", case.tc_id);
      }
    }
  }

  #[rstest]
  fn pk_round_trip(alice_pk: MlDsaPublicKey) {
    assert_eq!(MlDsaPublicKey::from_bytes(&alice_pk.to_bytes()), alice_pk);
    assert_eq!(MlDsaPublicKey::from(MlDsaPkBytes::from(alice_pk.clone())), alice_pk);

    #[cfg(feature = "serde")]
    assert_json_rt(&alice_pk);
  }

  #[rstest]
  fn backend_roundtrip(alice_pk: MlDsaPublicKey) {
    let inner = VerifyingKey::from(&alice_pk);
    assert_eq!(inner.encode().as_slice(), alice_pk.to_bytes());
    assert_eq!(MlDsaPublicKey::from(inner), alice_pk);
  }
}
