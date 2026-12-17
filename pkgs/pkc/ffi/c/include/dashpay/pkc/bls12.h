//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

#include <dashpay/_private/macros.h>
#include <dashpay/pkc/bls.h>
#include <dashpay/pkc/status.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#if defined(__cplusplus)
extern "C" {
#endif // defined(__cplusplus)
/** Bytes in a secret key, a big-endian scalar. */
#define DASHPKC_BLS12_SK_SIZE  32
/** Bytes in a compressed public key. */
#define DASHPKC_BLS12_PK_SIZE  48
/** Bytes in a compressed signature. */
#define DASHPKC_BLS12_SIG_SIZE 96

/** A secret key. */
typedef struct dashpkc_bls12_sk {
  uint8_t bytes[DASHPKC_BLS12_SK_SIZE];
  dashpkc_bls_scheme scheme;
} dashpkc_bls12_sk;

/** A public key. */
typedef struct dashpkc_bls12_pk {
  uint8_t bytes[DASHPKC_BLS12_PK_SIZE];
  dashpkc_bls_scheme scheme;
} dashpkc_bls12_pk;

/** A signature. */
typedef struct dashpkc_bls12_sig {
  uint8_t bytes[DASHPKC_BLS12_SIG_SIZE];
  dashpkc_bls_scheme scheme;
} dashpkc_bls12_sig;

/**
 * Parses a secret key, or with @p mod_order reduces any 32 bytes into one.
 *
 * @param[in]  scheme    The scheme of the key.
 * @param[in]  bytes     DASHPKC_BLS12_SK_SIZE bytes, a big-endian integer.
 * @param[in]  mod_order Whether to reduce @p bytes modulo the group order.
 * @param[out] out       The key, in its canonical encoding.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls12_sk_from_bytes(
  dashpkc_bls_scheme scheme, const uint8_t* bytes, bool mod_order, dashpkc_bls12_sk* out
);

/**
 * Derives a secret key from a seed of at least 32 bytes.
 *
 * @param[in]  scheme The scheme of the key.
 * @param[in]  seed   The input keying material, NULL only when @p len is zero.
 * @param[in]  len    The length of @p seed.
 * @param[out] out    The derived key.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls12_sk_from_seed(
  dashpkc_bls_scheme scheme, const uint8_t* seed, size_t len, dashpkc_bls12_sk* out
);

/**
 * Zeroes a secret key with writes the compiler cannot elide, unlike memset.
 *
 * @param[in,out] sk The key to wipe, or NULL for no effect.
 */
DASHPAY_EXPORT void dashpkc_bls12_sk_wipe(dashpkc_bls12_sk* sk);

/**
 * Derives the public key of a secret key.
 *
 * @param[in]  sk  A secret key.
 * @param[out] out The public key of @p sk, under its scheme.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status
dashpkc_bls12_sk_to_pk(const dashpkc_bls12_sk* sk, dashpkc_bls12_pk* out);

/**
 * Sums secret keys of one scheme.
 *
 * @param[in]  sks @p n secret keys.
 * @param[in]  n   The number of keys.
 * @param[out] out The sum.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status
dashpkc_bls12_sk_aggregate(const dashpkc_bls12_sk* sks, size_t n, dashpkc_bls12_sk* out);

/**
 * Evaluates the secret polynomial with coefficients @p sks at @p id.
 *
 * @param[in]  sks @p n secret keys of one scheme, constant term first.
 * @param[in]  n   The number of keys, at least two.
 * @param[in]  id  The participant id.
 * @param[out] out The participant's secret key share.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls12_sk_share(
  const dashpkc_bls12_sk* sks, size_t n, const dashpkc_bls_id* id, dashpkc_bls12_sk* out
);

/**
 * Interpolates secret key shares back to the constant term.
 *
 * Any @p n shares yield a key, so compare its public key against a trusted
 * one before relying on it.
 *
 * @param[in]  sks @p n secret key shares of one scheme.
 * @param[in]  ids The @p n participant ids, in the order of @p sks.
 * @param[in]  n   The number of shares, at least two.
 * @param[out] out The recovered secret key.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls12_sk_recover(
  const dashpkc_bls12_sk* sks, const dashpkc_bls_id* ids, size_t n, dashpkc_bls12_sk* out
);

/**
 * Parses a public key.
 *
 * @param[in]  scheme The scheme encoding @p bytes.
 * @param[in]  bytes  DASHPKC_BLS12_PK_SIZE bytes.
 * @param[out] out    The key, in its canonical encoding.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status
dashpkc_bls12_pk_from_bytes(dashpkc_bls_scheme scheme, const uint8_t* bytes, dashpkc_bls12_pk* out);

/**
 * Sums public keys of one scheme in G1.
 *
 * @param[in]  pks @p n public keys.
 * @param[in]  n   The number of keys.
 * @param[out] out The sum.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status
dashpkc_bls12_pk_aggregate(const dashpkc_bls12_pk* pks, size_t n, dashpkc_bls12_pk* out);

/**
 * Evaluates the polynomial with coefficients @p pks at @p id in G1.
 *
 * @param[in]  pks @p n public keys of one scheme, constant term first.
 * @param[in]  n   The number of keys, at least two.
 * @param[in]  id  The participant id.
 * @param[out] out The participant's public key share.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls12_pk_share(
  const dashpkc_bls12_pk* pks, size_t n, const dashpkc_bls_id* id, dashpkc_bls12_pk* out
);

/**
 * Interpolates public key shares back to the constant term in G1.
 *
 * @param[in]  pks @p n public key shares of one scheme.
 * @param[in]  ids The @p n participant ids, in the order of @p pks.
 * @param[in]  n   The number of shares, at least two.
 * @param[out] out The recovered public key.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls12_pk_recover(
  const dashpkc_bls12_pk* pks, const dashpkc_bls_id* ids, size_t n, dashpkc_bls12_pk* out
);

/**
 * Parses a signature.
 *
 * @param[in]  scheme The scheme encoding @p bytes.
 * @param[in]  bytes  DASHPKC_BLS12_SIG_SIZE bytes.
 * @param[out] out    The signature, in its canonical encoding.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls12_sig_from_bytes(
  dashpkc_bls_scheme scheme, const uint8_t* bytes, dashpkc_bls12_sig* out
);

/**
 * Sums signatures of one scheme in G2.
 *
 * @param[in]  sigs @p n signatures.
 * @param[in]  n    The number of signatures.
 * @param[out] out  The sum.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status
dashpkc_bls12_sig_aggregate(const dashpkc_bls12_sig* sigs, size_t n, dashpkc_bls12_sig* out);

/**
 * Evaluates the polynomial with coefficients @p sigs at @p id in G2.
 *
 * @param[in]  sigs @p n signatures of one scheme over one message, constant
 *                  term first.
 * @param[in]  n    The number of signatures, at least two.
 * @param[in]  id   The participant id.
 * @param[out] out  The participant's signature share.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls12_sig_share(
  const dashpkc_bls12_sig* sigs, size_t n, const dashpkc_bls_id* id, dashpkc_bls12_sig* out
);

/**
 * Interpolates signature shares back to the constant term in G2.
 *
 * @param[in]  sigs @p n signature shares of one scheme.
 * @param[in]  ids  The @p n participant ids, in the order of @p sigs.
 * @param[in]  n    The number of shares, at least two.
 * @param[out] out  The recovered signature.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls12_sig_recover(
  const dashpkc_bls12_sig* sigs, const dashpkc_bls_id* ids, size_t n, dashpkc_bls12_sig* out
);

/**
 * Signs under the rules of the key's scheme.
 *
 * @param[in]  sk  The signing key.
 * @param[in]  msg The message, NULL only when @p len is zero.
 * @param[in]  len The length of @p msg.
 * @param[out] out The signature, encoded under the key's scheme.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls12_sign(
  const dashpkc_bls12_sk* sk, const uint8_t* msg, size_t len, dashpkc_bls12_sig* out
);

/**
 * Signs under the rules of the scheme the key does not carry.
 *
 * @param[in]  sk  The signing key.
 * @param[in]  msg The message, NULL only when @p len is zero.
 * @param[in]  len The length of @p msg.
 * @param[out] out The signature, encoded under the key's scheme.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls12_sign_as(
  const dashpkc_bls12_sk* sk, const uint8_t* msg, size_t len, dashpkc_bls12_sig* out
);

/**
 * Verifies under the rules of the scheme @p pk and @p sig share.
 *
 * @param[in]  pk  The signer's public key.
 * @param[in]  msg The message, NULL only when @p len is zero.
 * @param[in]  len The length of @p msg.
 * @param[in]  sig The signature.
 *
 * @return DASHPKC_OK when @p sig verifies, DASHPKC_ERR_VERIFY_FAILED when it
 *         does not.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls12_verify(
  const dashpkc_bls12_pk* pk, const uint8_t* msg, size_t len, const dashpkc_bls12_sig* sig
);

/**
 * Verifies under the rules of the scheme other than the one @p pk and @p sig
 * share.
 *
 * @param[in]  pk  The signer's public key.
 * @param[in]  msg The message, NULL only when @p len is zero.
 * @param[in]  len The length of @p msg.
 * @param[in]  sig The signature.
 *
 * @return DASHPKC_OK when @p sig verifies, DASHPKC_ERR_VERIFY_FAILED when it
 *         does not.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls12_verify_as(
  const dashpkc_bls12_pk* pk, const uint8_t* msg, size_t len, const dashpkc_bls12_sig* sig
);

/**
 * Verifies an aggregate of signatures, each by one key over its own message,
 * under the rules of the scheme every value shares.
 *
 * @param[in]  pks      @p n public keys.
 * @param[in]  n        The number of keys and messages.
 * @param[in]  msgs     The @p n messages laid end to end.
 * @param[in]  msg_lens The length of each message.
 * @param[in]  sig      The aggregate signature.
 *
 * @return DASHPKC_OK when @p sig verifies, DASHPKC_ERR_VERIFY_FAILED when it
 *         does not.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls12_verify_aggregate(
  const dashpkc_bls12_pk* pks,
  size_t n,
  const uint8_t* msgs,
  const size_t* msg_lens,
  const dashpkc_bls12_sig* sig
);

/**
 * As dashpkc_bls12_verify_aggregate, under the rules of the scheme other than
 * the one every value shares.
 *
 * @param[in]  pks      @p n public keys.
 * @param[in]  n        The number of keys and messages.
 * @param[in]  msgs     The @p n messages laid end to end.
 * @param[in]  msg_lens The length of each message.
 * @param[in]  sig      The aggregate signature.
 *
 * @return DASHPKC_OK when @p sig verifies, DASHPKC_ERR_VERIFY_FAILED when it
 *         does not.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls12_verify_aggregate_as(
  const dashpkc_bls12_pk* pks,
  size_t n,
  const uint8_t* msgs,
  const size_t* msg_lens,
  const dashpkc_bls12_sig* sig
);
#if defined(__cplusplus)
}
#endif // defined(__cplusplus)
