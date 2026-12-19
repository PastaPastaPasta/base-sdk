//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

#include <dashpay/_private/call.hpp>
#include <dashpay/_private/expected.hpp>
#include <dashpay/pkc/status.h>

#include <cstdint>

namespace dashpay::pkc {
/** The failure of a BLS operation. */
enum class BlsError : int32_t {
  /** A value crossed into the library outside its contract. */
  FfiInvalidInput = DASHPKC_ERR_FFI_INVALID_INPUT,
  /** Paired lists differ in length. */
  CountMismatch = DASHPKC_ERR_COUNT_MISMATCH,
  /** A message repeats in an aggregate that needs distinct messages. */
  DuplicateMessage = DASHPKC_ERR_DUPLICATE_MESSAGE,
  /** Two participant ids reduce to one scalar. */
  DuplicateShareId = DASHPKC_ERR_DUPLICATE_SHARE_ID,
  /** An aggregation received no values. */
  EmptyAggregation = DASHPKC_ERR_EMPTY_AGGREGATION,
  /** A recipient index is past the end of a message. */
  IndexOutOfRange = DASHPKC_ERR_INDEX_OUT_OF_RANGE,
  /** A recipient index is above the supported maximum. */
  IndexTooLarge = DASHPKC_ERR_INDEX_TOO_LARGE,
  /** A share derivation received fewer than two master values. */
  InsufficientCoefficients = DASHPKC_ERR_INSUFFICIENT_COEFFICIENTS,
  /** A recovery received fewer shares than it needs. */
  InsufficientShares = DASHPKC_ERR_INSUFFICIENT_SHARES,
  /** A ciphertext is too short or not a whole number of cipher blocks. */
  InvalidCiphertextLength = DASHPKC_ERR_INVALID_CIPHERTEXT_LENGTH,
  /** An initialisation vector seed is all zeroes. */
  InvalidIvSeed = DASHPKC_ERR_INVALID_IV_SEED,
  /** Keying material is shorter than 32 bytes. */
  InvalidKeyMaterial = DASHPKC_ERR_INVALID_KEY_MATERIAL,
  /** A plaintext is empty or not a whole number of cipher blocks. */
  InvalidPlaintextLength = DASHPKC_ERR_INVALID_PLAINTEXT_LENGTH,
  /** Public key bytes are not a valid point. */
  InvalidPublicKey = DASHPKC_ERR_INVALID_PUBLIC_KEY,
  /** Secret key bytes are not a nonzero scalar below the group order. */
  InvalidSecretKey = DASHPKC_ERR_INVALID_SECRET_KEY,
  /** Bls24Signature bytes are not a valid point. */
  InvalidSignature = DASHPKC_ERR_INVALID_SIGNATURE,
  /** A threshold is below two or above the number of ids. */
  InvalidThreshold = DASHPKC_ERR_INVALID_THRESHOLD,
  /** A tweak is not below the group order, or its result is the identity. */
  InvalidTweak = DASHPKC_ERR_INVALID_TWEAK,
  /** A signature does not verify. */
  VerifyFailed = DASHPKC_ERR_VERIFY_FAILED,
  /** A participant id or secret key reduces to zero. */
  ZeroScalar = DASHPKC_ERR_ZERO_SCALAR,
  /** An envelope does not authenticate under the key. */
  DecryptFailed = DASHPKC_ERR_DECRYPT_FAILED,
  /** An envelope encodes past its size bound. */
  EnvelopeTooLarge = DASHPKC_ERR_ENVELOPE_TOO_LARGE,
};

/** A value, or the failure that withheld it. */
template <typename T>
using BlsResult = _private::tl::expected<T, BlsError>;

/** The failure value of a `BlsResult`. */
using BlsUnexpected = _private::tl::unexpected<BlsError>;

namespace _details {
/** Calls into the C interface for the BLS wrappers. */
using BlsFfi = _private::Ffi<dashpkc_status, DASHPKC_OK, BlsError, BlsError::FfiInvalidInput>;
} // namespace _details
} // namespace dashpay::pkc
