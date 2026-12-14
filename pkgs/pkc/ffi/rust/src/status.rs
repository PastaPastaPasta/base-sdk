//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Status codes the C interface returns.

use dash_ffi_meta::FfiInvalidInput;
use dash_pkc::bls::BlsError;

/// A failed call, numbered as its `dashpkc_status` enumerator.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(i32)]
pub(crate) enum Status {
  /// The caller broke the C contract rather than a dash-pkc rule.
  FfiInvalidInput = 1,
  CountMismatch = 2,
  DuplicateMessage = 3,
  DuplicateShareId = 4,
  EmptyAggregation = 5,
  IndexOutOfRange = 6,
  IndexTooLarge = 7,
  InsufficientCoefficients = 8,
  InsufficientShares = 9,
  InvalidCiphertextLength = 10,
  InvalidIvSeed = 11,
  InvalidKeyMaterial = 12,
  InvalidPlaintextLength = 13,
  InvalidPublicKey = 14,
  InvalidSecretKey = 15,
  InvalidSignature = 16,
  InvalidThreshold = 17,
  InvalidTweak = 18,
  VerifyFailed = 19,
  ZeroScalar = 20,
  DecryptFailed = 21,
  EnvelopeTooLarge = 22,
}

impl From<FfiInvalidInput> for Status {
  fn from(_: FfiInvalidInput) -> Self {
    Self::FfiInvalidInput
  }
}

impl From<BlsError> for Status {
  fn from(err: BlsError) -> Self {
    match err {
      BlsError::CountMismatch => Self::CountMismatch,
      BlsError::DecryptFailed => Self::DecryptFailed,
      BlsError::DuplicateMessage => Self::DuplicateMessage,
      BlsError::DuplicateShareId => Self::DuplicateShareId,
      BlsError::EmptyAggregation => Self::EmptyAggregation,
      BlsError::EnvelopeTooLarge => Self::EnvelopeTooLarge,
      BlsError::IndexOutOfRange => Self::IndexOutOfRange,
      BlsError::IndexTooLarge => Self::IndexTooLarge,
      BlsError::InsufficientCoefficients => Self::InsufficientCoefficients,
      BlsError::InsufficientShares => Self::InsufficientShares,
      BlsError::InvalidCiphertextLength => Self::InvalidCiphertextLength,
      BlsError::InvalidIvSeed => Self::InvalidIvSeed,
      BlsError::InvalidKeyMaterial => Self::InvalidKeyMaterial,
      BlsError::InvalidPlaintextLength => Self::InvalidPlaintextLength,
      BlsError::InvalidPublicKey => Self::InvalidPublicKey,
      BlsError::InvalidSecretKey => Self::InvalidSecretKey,
      BlsError::InvalidSignature => Self::InvalidSignature,
      BlsError::InvalidThreshold => Self::InvalidThreshold,
      BlsError::InvalidTweak => Self::InvalidTweak,
      BlsError::VerifyFailed => Self::VerifyFailed,
      BlsError::ZeroScalar => Self::ZeroScalar,
    }
  }
}

/// The `dashpkc_status` a call returns, zero on success.
pub(crate) fn code(result: Result<(), Status>) -> i32 {
  match result {
    Ok(()) => 0,
    Err(status) => status as i32,
  }
}
