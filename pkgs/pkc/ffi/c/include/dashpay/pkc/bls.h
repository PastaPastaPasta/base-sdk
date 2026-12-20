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
/** Bytes in a threshold participant id. */
#define DASHPKC_BLS_ID_SIZE 32

/** A scheme, fixing a value's encoding and the rules it signs under. */
typedef enum dashpkc_bls_scheme {
  /** The IETF basic scheme over IETF encodings. */
  DASHPKC_BLS_SCHEME_BASIC = 0,
  /** The legacy scheme, signing a digest with the Chia hash to curve, over
   *  Chia encodings. Its parsers accept points outside the prime-order
   *  subgroup, as Chia encodings do. */
  DASHPKC_BLS_SCHEME_LEGACY = 1,
} dashpkc_bls_scheme;

// The library reads the enum as int32_t, which -fshort-enums would narrow.
DASHPAY_STATIC_ASSERT(
  sizeof(dashpkc_bls_scheme) == sizeof(int32_t), "dashpkc_bls_scheme is not 32 bits"
);

/** A threshold participant id, read as a big-endian integer. */
typedef struct dashpkc_bls_id {
  uint8_t bytes[DASHPKC_BLS_ID_SIZE];
} dashpkc_bls_id;

#if defined(__cplusplus)
}
#endif // defined(__cplusplus)
