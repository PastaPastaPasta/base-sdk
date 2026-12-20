//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

#include <dashpay/_private/macros.h>

#include <stddef.h>
#include <stdint.h>

#if defined(__cplusplus)
extern "C" {
#endif // defined(__cplusplus)
/** Bytes in a hash digest. */
#define DASHPOW_SIZE 32

/** Outcome of a call, which changes its context only on DASHPOW_OK. */
typedef enum dashpow_status {
  /** The call succeeded. */
  DASHPOW_OK = 0,
  /** The caller passed a NULL pointer where the call needs one. */
  DASHPOW_ERR_FFI_INVALID_INPUT = 1,
} dashpow_status;

DASHPAY_STATIC_ASSERT(sizeof(dashpow_status) == sizeof(int32_t), "dashpow_status is not 32 bits");

/** Storage for a message in progress, which the caller allocates. */
typedef struct dashpow_context {
  //! Internal state.
  uint64_t opaque[32];
} dashpow_context;

/**
 * Prepares a context for a new message.
 *
 * @param[out] cc  Context to prepare.
 *
 * @return DASHPOW_OK, or DASHPOW_ERR_FFI_INVALID_INPUT for a NULL @p cc.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpow_status dashpow_open(dashpow_context* cc);

/**
 * Accumulates bytes to the message in progress.
 *
 * @p data lies outside @p cc.
 *
 * @param[in,out] cc    Context that dashpow_open() prepared.
 * @param[in]     data  Bytes to feed, which may be NULL when @p len is zero.
 * @param[in]     len   Number of bytes at @p data.
 *
 * @return DASHPOW_OK, or DASHPOW_ERR_FFI_INVALID_INPUT for a NULL @p cc, or
 *         for a NULL @p data with a nonzero @p len.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpow_status
dashpow(dashpow_context* cc, const void* data, size_t len);

/**
 * Writes the hash digest of the message, then prepares the context
 * for a new message.
 *
 * The digest is little-endian, the byte order of a block hash. @p dst lies
 * outside @p cc.
 *
 * @param[in,out] cc   Context that holds the message.
 * @param[out]    dst  DASHPOW_SIZE bytes to write the digest to.
 *
 * @return DASHPOW_OK, or DASHPOW_ERR_FFI_INVALID_INPUT for a NULL @p cc or
 *         @p dst.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpow_status dashpow_close(dashpow_context* cc, void* dst);
#if defined(__cplusplus)
}
#endif // defined(__cplusplus)
