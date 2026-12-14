//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! The scheme a value carries, and the dash-pkc type it selects.

use crate::prelude::*;
use crate::status::Status;

use dash_pkc::bls::{BlsScChia, BlsScIetf, BlsScheme};
use dash_pkc::bls12::{Bls12PublicKey, Bls12SecretKey, Bls12Signature};

/// A scheme, which C names by its `dashpkc_bls_scheme` tag.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum Scheme {
  Basic,
  Legacy,
}

impl Scheme {
  /// The scheme every tag in a list names.
  ///
  /// An empty list names none, and every scheme refuses it alike, so it
  /// resolves to `Basic`.
  ///
  /// # Errors
  ///
  /// Returns `FfiInvalidInput` when a tag is out of range or two tags differ.
  pub(crate) fn of_list(tags: impl IntoIterator<Item = i32>) -> Result<Self, Status> {
    let mut found = None;
    for tag in tags {
      let scheme = Self::try_from(tag)?;
      if found.is_some_and(|seen| seen != scheme) {
        return Err(Status::FfiInvalidInput);
      }
      found = Some(scheme);
    }
    Ok(found.unwrap_or(Self::Basic))
  }

  /// The tag `dashpkc_bls_scheme` gives the scheme.
  pub(crate) const fn tag(self) -> i32 {
    match self {
      Self::Basic => 0,
      Self::Legacy => 1,
    }
  }
}

impl TryFrom<i32> for Scheme {
  type Error = Status;

  fn try_from(tag: i32) -> Result<Self, Status> {
    match tag {
      0 => Ok(Self::Basic),
      1 => Ok(Self::Legacy),
      _ => Err(Status::FfiInvalidInput),
    }
  }
}

/// What a scheme does with an operation that reaches the identity.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum Identity {
  /// The operation fails, as no parser of the scheme takes the identity back.
  Refused,
  /// The operation returns the identity's encoding, as Chia callers expect.
  Returned,
}

/// The 32-byte digest legacy rules sign, the only message they take.
///
/// # Errors
///
/// Returns `FfiInvalidInput` when `msg` is not 32 bytes. Rust callers cannot
/// pass one, so the length is a C contract rather than a dash-pkc rule.
fn digest(msg: &[u8]) -> Result<&[u8; 32], Status> {
  msg.try_into().map_err(|_| Status::FfiInvalidInput)
}

/// A dash-pkc scheme with its tag and the rules it signs under.
pub(crate) trait Rules: BlsScheme {
  /// The tag of values encoded under the scheme.
  const SCHEME: Scheme;

  /// What aggregation and share derivation do on reaching the identity.
  const IDENTITY: Identity;

  /// Signs `msg` under the scheme's rules.
  ///
  /// # Errors
  ///
  /// Returns `FfiInvalidInput` when the rules refuse a message of its length.
  fn sign(sk: &Bls12SecretKey<Self>, msg: &[u8]) -> Result<Bls12Signature<Self>, Status>;

  /// Verifies `sig` by `pk` over `msg` under the scheme's rules.
  ///
  /// # Errors
  ///
  /// Returns `VerifyFailed` when `sig` does not verify, or `FfiInvalidInput`
  /// when the rules refuse a message of its length.
  fn verify(pk: &Bls12PublicKey<Self>, msg: &[u8], sig: &Bls12Signature<Self>) -> Result<(), Status>;

  /// Verifies `sig` aggregates one signature per key, each over the message at
  /// that key's index.
  ///
  /// # Errors
  ///
  /// Returns `CountMismatch` when the key and message counts differ,
  /// `EmptyAggregation` when no keys are given, `DuplicateMessage` when the
  /// rules need distinct messages, or fails as [`Self::verify`] does.
  fn verify_aggregate(sig: &Bls12Signature<Self>, msgs: &[&[u8]], pks: &[&Bls12PublicKey<Self>]) -> Result<(), Status>;
}

impl Rules for BlsScIetf {
  const SCHEME: Scheme = Scheme::Basic;
  const IDENTITY: Identity = Identity::Refused;

  fn sign(sk: &Bls12SecretKey<Self>, msg: &[u8]) -> Result<Bls12Signature<Self>, Status> {
    Ok(sk.sign_message(msg))
  }

  fn verify(pk: &Bls12PublicKey<Self>, msg: &[u8], sig: &Bls12Signature<Self>) -> Result<(), Status> {
    Ok(pk.verify_message(msg, sig)?)
  }

  fn verify_aggregate(sig: &Bls12Signature<Self>, msgs: &[&[u8]], pks: &[&Bls12PublicKey<Self>]) -> Result<(), Status> {
    Ok(sig.verify_aggregates_messages(msgs, pks)?)
  }
}

impl Rules for BlsScChia {
  const SCHEME: Scheme = Scheme::Legacy;
  const IDENTITY: Identity = Identity::Returned;

  fn sign(sk: &Bls12SecretKey<Self>, msg: &[u8]) -> Result<Bls12Signature<Self>, Status> {
    Ok(sk.sign_digest(digest(msg)?))
  }

  fn verify(pk: &Bls12PublicKey<Self>, msg: &[u8], sig: &Bls12Signature<Self>) -> Result<(), Status> {
    Ok(pk.verify_digest(digest(msg)?, sig)?)
  }

  fn verify_aggregate(sig: &Bls12Signature<Self>, msgs: &[&[u8]], pks: &[&Bls12PublicKey<Self>]) -> Result<(), Status> {
    let digests = msgs
      .iter()
      .map(|msg| digest(msg).copied())
      .collect::<Result<Vec<_>, _>>()?;
    Ok(sig.verify_aggregates_digests(&digests, pks)?)
  }
}

/// The dash-pkc type of the basic scheme, for the macros to name.
pub(crate) type PkcBasic = BlsScIetf;
/// The dash-pkc type of the legacy scheme, for the macros to name.
pub(crate) type PkcLegacy = BlsScChia;

/// Runs `$body` with `$s` naming the dash-pkc scheme that `$scheme` selects.
macro_rules! dispatch {
  ($scheme:expr, $s:ident => $body:expr) => {
    match $scheme {
      $crate::bls::scheme::Scheme::Basic => {
        type $s = $crate::bls::scheme::PkcBasic;
        $body
      }
      $crate::bls::scheme::Scheme::Legacy => {
        type $s = $crate::bls::scheme::PkcLegacy;
        $body
      }
    }
  };
}

/// Runs `$body` with `$s` naming the dash-pkc scheme that `$scheme` selects
/// and `$r` naming the scheme whose rules `_as` operations apply.
macro_rules! dispatch_as {
  ($scheme:expr, $s:ident, $r:ident => $body:expr) => {
    match $scheme {
      $crate::bls::scheme::Scheme::Basic => {
        type $s = $crate::bls::scheme::PkcBasic;
        type $r = $crate::bls::scheme::PkcLegacy;
        $body
      }
      $crate::bls::scheme::Scheme::Legacy => {
        type $s = $crate::bls::scheme::PkcLegacy;
        type $r = $crate::bls::scheme::PkcBasic;
        $body
      }
    }
  };
}

pub(crate) use {dispatch, dispatch_as};

/// Parses every item of a list, for operations that take references.
///
/// # Errors
///
/// Returns the first error `parse` returns.
pub(crate) fn parse_all<T, U>(items: &[T], parse: impl Fn(&T) -> Result<U, Status>) -> Result<Vec<U>, Status> {
  items.iter().map(parse).collect()
}
