//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! SLH-DSA-SHA2-128s signature.

use super::sig_bytes::{SlhDsaSigBytes, SLHDSA_SIG_LEN};

#[cfg(feature = "codec")]
use dash_types::type_id::Unencodable;
use dash_types::{qtypestr, type_cvrt};
use hex_conservative::DisplayHex;
use hybrid_array::Array;
use slh_dsa::{Sha2_128s, Signature};

use core::fmt::{Debug, Formatter, Result as FmtResult};
use core::hash::{Hash, Hasher};

/// An SLH-DSA-SHA2-128s signature.
#[derive(Clone, PartialEq)]
#[cfg_attr(feature = "codec", derive(Unencodable))]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(into = "SlhDsaSigBytes", from = "SlhDsaSigBytes"))]
pub struct SlhDsaSignature(Signature<Sha2_128s>);

impl SlhDsaSignature {
  pub(super) fn from_inner(inner: Signature<Sha2_128s>) -> Self {
    Self(inner)
  }

  pub(super) fn as_inner(&self) -> &Signature<Sha2_128s> {
    &self.0
  }

  /// Parses a signature from its encoding. Every encoding is a signature.
  pub fn from_bytes(bytes: &[u8; SLHDSA_SIG_LEN]) -> Self {
    Self(Signature::from(&Array::from(*bytes)))
  }

  /// Emits the encoding.
  pub fn to_bytes(&self) -> [u8; SLHDSA_SIG_LEN] {
    self.0.to_bytes().into()
  }
}

impl Debug for SlhDsaSignature {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    qtypestr(f, core::any::type_name::<Self>())?;
    write!(f, "({})", self.to_bytes().as_hex())
  }
}

impl Eq for SlhDsaSignature {}

impl Hash for SlhDsaSignature {
  fn hash<H: Hasher>(&self, state: &mut H) {
    self.to_bytes().hash(state);
  }
}

type_cvrt!(From<SlhDsaSignature> for SlhDsaSigBytes, |sig| {
  Self::from_bytes(sig.to_bytes())
});

type_cvrt!(From<SlhDsaSigBytes> for SlhDsaSignature, |bytes| {
  Self::from_bytes(bytes.as_bytes())
});

type_cvrt!(From<SlhDsaSignature> for Signature<Sha2_128s>, |sig| {
  sig.0.clone()
});

type_cvrt!(From<Signature<Sha2_128s>> for SlhDsaSignature, |inner| {
  Self(inner.clone())
});

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::slhdsa::{SlhDsaCtxStr, SlhDsaPublicKey, SlhDsaSecretKey, SLHDSA_CTX_MAX_LEN};
  use crate::tests::slhdsa::*;

  #[cfg(feature = "serde")]
  use dash_dev::assert_json_rt;
  use rstest::rstest;

  #[rstest]
  fn the_signature_round_trips(alice_sig: SlhDsaSignature) {
    assert_eq!(SlhDsaSignature::from_bytes(&alice_sig.to_bytes()), alice_sig);
    assert_eq!(
      SlhDsaSignature::from(SlhDsaSigBytes::from(alice_sig.clone())),
      alice_sig
    );

    #[cfg(feature = "serde")]
    assert_json_rt(&alice_sig);
  }

  #[rstest]
  fn signature_verifies_under_its_own_key_and_context(
    alice_sk: SlhDsaSecretKey,
    alice_pk: SlhDsaPublicKey,
    bob_sk: SlhDsaSecretKey,
  ) {
    let ctx = SlhDsaCtxStr::from_bytes(CTX).unwrap();
    let sig = alice_sk.sign_message(MSG, ctx);

    assert!(alice_pk.verify_message(MSG, ctx, &sig).is_ok());
    assert!(alice_pk.verify_message(b"another message", ctx, &sig).is_err());
    assert!(alice_pk.verify_message(MSG, SlhDsaCtxStr::default(), &sig).is_err());
    assert!(bob_sk.public_key().verify_message(MSG, ctx, &sig).is_err());
  }

  #[rstest]
  fn longest_context_signs(alice_sk: SlhDsaSecretKey, alice_pk: SlhDsaPublicKey) {
    let ctx = SlhDsaCtxStr::from_bytes(&[0u8; SLHDSA_CTX_MAX_LEN]).unwrap();
    let sig = alice_sk.sign_message(MSG, ctx);

    assert!(alice_pk.verify_message(MSG, ctx, &sig).is_ok());
  }

  #[rstest]
  fn backend_roundtrip(alice_sig: SlhDsaSignature) {
    let inner = Signature::from(&alice_sig);
    assert_eq!(inner.to_bytes().as_slice(), alice_sig.to_bytes());
    assert_eq!(SlhDsaSignature::from(inner), alice_sig);
  }
}
