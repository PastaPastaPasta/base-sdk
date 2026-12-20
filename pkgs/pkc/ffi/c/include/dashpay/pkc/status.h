//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

#include <dashpay/_private/macros.h>

#include <stdint.h>

#if defined(__cplusplus)
extern "C" {
#endif // defined(__cplusplus)
/** Outcome of a call, which writes its out parameter only on DASHPKC_OK. */
typedef enum dashpkc_status {
  /** The call succeeded. */
  DASHPKC_OK = 0,
  /** The caller passed a NULL pointer, an overflowing length or a value outside
   *  its enum. */
  DASHPKC_ERR_FFI_INVALID_INPUT = 1,
  /** Paired lists differ in length. */
  DASHPKC_ERR_COUNT_MISMATCH = 2,
  /** A message repeats in an aggregate that needs distinct messages. */
  DASHPKC_ERR_DUPLICATE_MESSAGE = 3,
  /** Two participant ids reduce to one scalar. */
  DASHPKC_ERR_DUPLICATE_SHARE_ID = 4,
  /** An aggregation received no values. */
  DASHPKC_ERR_EMPTY_AGGREGATION = 5,
  /** A recipient index is past the end of a message. */
  DASHPKC_ERR_INDEX_OUT_OF_RANGE = 6,
  /** A recipient index is above the supported maximum. */
  DASHPKC_ERR_INDEX_TOO_LARGE = 7,
  /** A share derivation received fewer than two master values. */
  DASHPKC_ERR_INSUFFICIENT_COEFFICIENTS = 8,
  /** A recovery received fewer than two shares. */
  DASHPKC_ERR_INSUFFICIENT_SHARES = 9,
  /** A ciphertext is empty or not a whole number of cipher blocks. */
  DASHPKC_ERR_INVALID_CIPHERTEXT_LENGTH = 10,
  /** An initialisation vector seed is all zeroes. */
  DASHPKC_ERR_INVALID_IV_SEED = 11,
  /** A seed is shorter than 32 bytes. */
  DASHPKC_ERR_INVALID_KEY_MATERIAL = 12,
  /** A plaintext is empty or not a whole number of cipher blocks. */
  DASHPKC_ERR_INVALID_PLAINTEXT_LENGTH = 13,
  /** A public key is not a valid point in G1 under its scheme. */
  DASHPKC_ERR_INVALID_PUBLIC_KEY = 14,
  /** A secret key is not a nonzero scalar below the group order. */
  DASHPKC_ERR_INVALID_SECRET_KEY = 15,
  /** A signature is not a valid point in G2 under its scheme. */
  DASHPKC_ERR_INVALID_SIGNATURE = 16,
  /** A threshold is below two or above the number of ids. */
  DASHPKC_ERR_INVALID_THRESHOLD = 17,
  /** A tweak is not below the group order, or its result is the identity. */
  DASHPKC_ERR_INVALID_TWEAK = 18,
  /** A signature does not verify. */
  DASHPKC_ERR_VERIFY_FAILED = 19,
  /** A participant id or secret key reduces to zero. */
  DASHPKC_ERR_ZERO_SCALAR = 20,
  /** An envelope does not authenticate under the key. */
  DASHPKC_ERR_DECRYPT_FAILED = 21,
  /** An envelope encodes past its size bound. */
  DASHPKC_ERR_ENVELOPE_TOO_LARGE = 22,
} dashpkc_status;

// The library reads the enum as int32_t, which -fshort-enums would narrow.
DASHPAY_STATIC_ASSERT(sizeof(dashpkc_status) == sizeof(int32_t), "dashpkc_status is not 32 bits");
#if defined(__cplusplus)
}
#endif // defined(__cplusplus)
