//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

#include <dashpay/_private/macros.h>
#include <dashpay/pkc/status.h>

#include <stddef.h>
#include <stdint.h>

#if defined(__cplusplus)
extern "C" {
#endif // defined(__cplusplus)
/** Bytes in a secret key, a big-endian scalar. */
#define DASHPKC_BLS24_SK_SIZE  52
/** Bytes in a compressed public key, a point in G2. */
#define DASHPKC_BLS24_PK_SIZE  256
/** Bytes in a compressed signature, a point in G1. */
#define DASHPKC_BLS24_SIG_SIZE 64

/** A secret key. */
typedef struct dashpkc_bls24_sk {
  uint8_t bytes[DASHPKC_BLS24_SK_SIZE];
} dashpkc_bls24_sk;

/** A public key. */
typedef struct dashpkc_bls24_pk {
  uint8_t bytes[DASHPKC_BLS24_PK_SIZE];
} dashpkc_bls24_pk;

/** A signature, or a proof of possession. */
typedef struct dashpkc_bls24_sig {
  uint8_t bytes[DASHPKC_BLS24_SIG_SIZE];
} dashpkc_bls24_sig;

/**
 * Parses a secret key.
 *
 * @param[in]  bytes DASHPKC_BLS24_SK_SIZE bytes, a big-endian integer.
 * @param[out] out   The key.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status
dashpkc_bls24_sk_from_bytes(const uint8_t* bytes, dashpkc_bls24_sk* out);

/**
 * Derives a secret key by KeyGen from keying material of at least 32 bytes.
 *
 * @param[in]  ikm The input keying material, NULL only when @p len is zero.
 * @param[in]  len The length of @p ikm.
 * @param[out] out The derived key.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status
dashpkc_bls24_sk_from_ikm(const uint8_t* ikm, size_t len, dashpkc_bls24_sk* out);

/**
 * Generates a secret key from the operating system's random source. The
 * process aborts when the source fails, which no status reports.
 *
 * @param[out] out The generated key.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls24_sk_generate(dashpkc_bls24_sk* out);

/**
 * Zeroes a secret key with writes the compiler cannot elide, unlike memset.
 *
 * @param[in,out] sk The key to zero, or NULL for no effect.
 */
DASHPAY_EXPORT void dashpkc_bls24_sk_zeroize(dashpkc_bls24_sk* sk);

/**
 * Derives the public key of a secret key.
 *
 * @param[in]  sk  A secret key.
 * @param[out] out The public key of @p sk.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status
dashpkc_bls24_sk_public_key(const dashpkc_bls24_sk* sk, dashpkc_bls24_pk* out);

/**
 * Checks that a public key belongs to a secret key.
 *
 * @param[in] sk A secret key.
 * @param[in] pk The public key to check.
 *
 * @return DASHPKC_OK when @p pk is the public key of @p sk,
 *         DASHPKC_ERR_VERIFY_FAILED when it is not.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status
dashpkc_bls24_sk_verify_pubkey(const dashpkc_bls24_sk* sk, const dashpkc_bls24_pk* pk);

/**
 * Parses a public key.
 *
 * @param[in]  bytes DASHPKC_BLS24_PK_SIZE bytes.
 * @param[out] out   The key.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status
dashpkc_bls24_pk_from_bytes(const uint8_t* bytes, dashpkc_bls24_pk* out);

/**
 * Parses a signature.
 *
 * @param[in]  bytes DASHPKC_BLS24_SIG_SIZE bytes.
 * @param[out] out   The signature.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status
dashpkc_bls24_sig_from_bytes(const uint8_t* bytes, dashpkc_bls24_sig* out);
#if defined(__cplusplus)
}
#endif // defined(__cplusplus)
