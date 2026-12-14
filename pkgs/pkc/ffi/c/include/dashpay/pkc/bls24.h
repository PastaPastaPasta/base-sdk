//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

#include <dashpay/_private/macros.h>
#include <dashpay/pkc/bls.h>
#include <dashpay/pkc/status.h>

#include <stddef.h>
#include <stdint.h>

#if defined(__cplusplus)
extern "C" {
#endif // defined(__cplusplus)
/** Bytes in a secret key, a big-endian scalar. */
#define DASHPKC_BLS24_SK_SIZE     52
/** Bytes in a compressed public key, a point in G2. */
#define DASHPKC_BLS24_PK_SIZE     256
/** Bytes in a compressed signature, a point in G1. */
#define DASHPKC_BLS24_SIG_SIZE    64
/** Bytes in a digest the digest operations take. */
#define DASHPKC_BLS24_DIGEST_SIZE 32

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

/**
 * Signs a digest.
 *
 * @param[in]  sk     The signing key.
 * @param[in]  digest DASHPKC_BLS24_DIGEST_SIZE bytes.
 * @param[out] out    The signature.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls24_sk_sign_digest(
  const dashpkc_bls24_sk* sk, const uint8_t* digest, dashpkc_bls24_sig* out
);

/**
 * Signs a message of any length, hashed to the curve.
 *
 * @param[in]  sk  The signing key.
 * @param[in]  msg The message, NULL only when @p len is zero.
 * @param[in]  len The length of @p msg.
 * @param[out] out The signature.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls24_sk_sign_message(
  const dashpkc_bls24_sk* sk, const uint8_t* msg, size_t len, dashpkc_bls24_sig* out
);

/**
 * Proves possession of a secret key by signing its public key.
 *
 * @param[in]  sk  The key to prove.
 * @param[out] out The proof.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status
dashpkc_bls24_sk_prove_possession(const dashpkc_bls24_sk* sk, dashpkc_bls24_sig* out);

/**
 * Verifies a signature over a digest.
 *
 * @param[in] pk     The signer's public key.
 * @param[in] digest DASHPKC_BLS24_DIGEST_SIZE bytes.
 * @param[in] sig    The signature.
 *
 * @return DASHPKC_OK when @p sig verifies, DASHPKC_ERR_VERIFY_FAILED when it
 *         does not.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls24_pk_verify_digest(
  const dashpkc_bls24_pk* pk, const uint8_t* digest, const dashpkc_bls24_sig* sig
);

/**
 * Verifies a signature over a message of any length.
 *
 * @param[in] pk  The signer's public key.
 * @param[in] msg The message, NULL only when @p len is zero.
 * @param[in] len The length of @p msg.
 * @param[in] sig The signature.
 *
 * @return DASHPKC_OK when @p sig verifies, DASHPKC_ERR_VERIFY_FAILED when it
 *         does not.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls24_pk_verify_message(
  const dashpkc_bls24_pk* pk, const uint8_t* msg, size_t len, const dashpkc_bls24_sig* sig
);

/**
 * Verifies a proof of possession of the secret key behind a public key.
 *
 * @param[in] pk  The public key.
 * @param[in] pop The proof.
 *
 * @return DASHPKC_OK when @p pop verifies, DASHPKC_ERR_VERIFY_FAILED when it
 *         does not.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status
dashpkc_bls24_pk_verify_possession(const dashpkc_bls24_pk* pk, const dashpkc_bls24_sig* pop);

/**
 * Adds a tweak to a secret key, modulo the group order.
 *
 * @param[in]  sk    A secret key.
 * @param[in]  tweak DASHPKC_BLS24_SK_SIZE bytes, a big-endian integer below
 *                   the group order.
 * @param[out] out   The sum.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status
dashpkc_bls24_sk_add_tweak(const dashpkc_bls24_sk* sk, const uint8_t* tweak, dashpkc_bls24_sk* out);

/**
 * Multiplies a secret key by a tweak, modulo the group order.
 *
 * @param[in]  sk    A secret key.
 * @param[in]  tweak DASHPKC_BLS24_SK_SIZE bytes, a nonzero big-endian integer
 *                   below the group order.
 * @param[out] out   The product.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status
dashpkc_bls24_sk_mul_tweak(const dashpkc_bls24_sk* sk, const uint8_t* tweak, dashpkc_bls24_sk* out);

/**
 * Negates a secret key, modulo the group order.
 *
 * @param[in]  sk  A secret key.
 * @param[out] out The negation.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status
dashpkc_bls24_sk_negate(const dashpkc_bls24_sk* sk, dashpkc_bls24_sk* out);

/**
 * Adds the generator times a tweak to a public key, matching
 * dashpkc_bls24_sk_add_tweak on its secret key.
 *
 * @param[in]  pk    A public key.
 * @param[in]  tweak DASHPKC_BLS24_SK_SIZE bytes, a big-endian integer below
 *                   the group order.
 * @param[out] out   The sum.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status
dashpkc_bls24_pk_add_tweak(const dashpkc_bls24_pk* pk, const uint8_t* tweak, dashpkc_bls24_pk* out);

/**
 * Multiplies a public key by a tweak, matching dashpkc_bls24_sk_mul_tweak on
 * its secret key.
 *
 * @param[in]  pk    A public key.
 * @param[in]  tweak DASHPKC_BLS24_SK_SIZE bytes, a nonzero big-endian integer
 *                   below the group order.
 * @param[out] out   The product.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status
dashpkc_bls24_pk_mul_tweak(const dashpkc_bls24_pk* pk, const uint8_t* tweak, dashpkc_bls24_pk* out);

/**
 * Negates a public key, matching dashpkc_bls24_sk_negate on its secret key.
 *
 * @param[in]  pk  A public key.
 * @param[out] out The negation.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status
dashpkc_bls24_pk_negate(const dashpkc_bls24_pk* pk, dashpkc_bls24_pk* out);

/**
 * Sums secret keys, modulo the group order.
 *
 * @param[in]  sks @p n secret keys.
 * @param[in]  n   The number of keys.
 * @param[out] out The sum, the key behind the sum of the keys' signatures.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status
dashpkc_bls24_sk_aggregate(const dashpkc_bls24_sk* sks, size_t n, dashpkc_bls24_sk* out);

/**
 * Sums public keys. The sum admits rogue keys, so verify each key's proof of
 * possession first.
 *
 * @param[in]  pks @p n public keys.
 * @param[in]  n   The number of keys.
 * @param[out] out The sum.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status
dashpkc_bls24_pk_aggregate(const dashpkc_bls24_pk* pks, size_t n, dashpkc_bls24_pk* out);

/**
 * Sums signatures.
 *
 * @param[in]  sigs @p n signatures.
 * @param[in]  n    The number of signatures.
 * @param[out] out  The sum.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status
dashpkc_bls24_sig_aggregate(const dashpkc_bls24_sig* sigs, size_t n, dashpkc_bls24_sig* out);

/**
 * Subtracts a signature from an aggregate, leaving the aggregate of the rest.
 * Nothing checks that @p other is part of @p sig.
 *
 * @param[in]  sig   The aggregate.
 * @param[in]  other The signature to remove.
 * @param[out] out   The difference.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls24_sig_sub_insecure(
  const dashpkc_bls24_sig* sig, const dashpkc_bls24_sig* other, dashpkc_bls24_sig* out
);

/**
 * Verifies an aggregate of signatures, each by one key over the digest at
 * that key's index. Verify each key's proof of possession first.
 *
 * @param[in] sig       The aggregate signature.
 * @param[in] digests   @p n_digests digests of DASHPKC_BLS24_DIGEST_SIZE
 *                      bytes, laid end to end.
 * @param[in] n_digests The number of digests.
 * @param[in] pks       @p n_pks public keys.
 * @param[in] n_pks     The number of keys.
 *
 * @return DASHPKC_OK when @p sig verifies, DASHPKC_ERR_VERIFY_FAILED when it
 *         does not, or the status of another failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls24_sig_verify_aggregates_digests(
  const dashpkc_bls24_sig* sig,
  const uint8_t* digests,
  size_t n_digests,
  const dashpkc_bls24_pk* pks,
  size_t n_pks
);

/**
 * Verifies an aggregate of signatures, each by one key over the message at
 * that key's index. Messages may repeat, so verify each key's proof of
 * possession first.
 *
 * @param[in] sig      The aggregate signature.
 * @param[in] msgs     The @p n_msgs messages laid end to end.
 * @param[in] msg_lens The length of each message.
 * @param[in] n_msgs   The number of messages.
 * @param[in] pks      @p n_pks public keys.
 * @param[in] n_pks    The number of keys.
 *
 * @return DASHPKC_OK when @p sig verifies, DASHPKC_ERR_VERIFY_FAILED when it
 *         does not, or the status of another failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls24_sig_verify_aggregates_messages(
  const dashpkc_bls24_sig* sig,
  const uint8_t* msgs,
  const size_t* msg_lens,
  size_t n_msgs,
  const dashpkc_bls24_pk* pks,
  size_t n_pks
);

/**
 * Verifies an aggregate of signatures, every one over the same digest. Only
 * the sum of the keys is bound, so verify each key's proof of possession
 * first.
 *
 * @param[in] sig    The aggregate signature.
 * @param[in] digest DASHPKC_BLS24_DIGEST_SIZE bytes.
 * @param[in] pks    @p n_pks public keys.
 * @param[in] n_pks  The number of keys.
 *
 * @return DASHPKC_OK when @p sig verifies, DASHPKC_ERR_VERIFY_FAILED when it
 *         does not, or the status of another failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls24_sig_fast_verify_aggregates_digest(
  const dashpkc_bls24_sig* sig, const uint8_t* digest, const dashpkc_bls24_pk* pks, size_t n_pks
);

/**
 * Verifies an aggregate of signatures, every one over the same message. Only
 * the sum of the keys is bound, so verify each key's proof of possession
 * first.
 *
 * @param[in] sig   The aggregate signature.
 * @param[in] msg   The message, NULL only when @p len is zero.
 * @param[in] len   The length of @p msg.
 * @param[in] pks   @p n_pks public keys.
 * @param[in] n_pks The number of keys.
 *
 * @return DASHPKC_OK when @p sig verifies, DASHPKC_ERR_VERIFY_FAILED when it
 *         does not, or the status of another failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls24_sig_fast_verify_aggregates_message(
  const dashpkc_bls24_sig* sig,
  const uint8_t* msg,
  size_t len,
  const dashpkc_bls24_pk* pks,
  size_t n_pks
);

/**
 * Splits a secret key into one share per participant, any @p threshold of
 * which recover it. The polynomial draws from the operating system's random
 * source, and the process aborts when the source fails.
 *
 * @param[in]  sk        The secret key.
 * @param[in]  threshold The number of shares that recover @p sk, at least
 *                       two and at most @p n.
 * @param[in]  ids       @p n distinct, nonzero participant ids.
 * @param[in]  n         The number of participants.
 * @param[out] out       @p n slots for the shares, in the order of @p ids.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls24_sk_split(
  const dashpkc_bls24_sk* sk,
  size_t threshold,
  const dashpkc_bls_id* ids,
  size_t n,
  dashpkc_bls24_sk* out
);

/**
 * Evaluates the secret polynomial with coefficients @p sks at @p id.
 *
 * @param[in]  sks @p n secret keys, constant term first.
 * @param[in]  n   The number of keys, at least two.
 * @param[in]  id  The nonzero participant id.
 * @param[out] out The participant's secret key share.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls24_sk_derive_share(
  const dashpkc_bls24_sk* sks, size_t n, const dashpkc_bls_id* id, dashpkc_bls24_sk* out
);

/**
 * Interpolates secret key shares back to the constant term.
 *
 * Any @p n shares yield a key, so compare its public key against a trusted
 * one before relying on it.
 *
 * @param[in]  sks @p n secret key shares.
 * @param[in]  ids The @p n distinct, nonzero participant ids, in the order of
 *                 @p sks.
 * @param[in]  n   The number of shares, at least two.
 * @param[out] out The recovered secret key.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls24_sk_recover_shares(
  const dashpkc_bls24_sk* sks, const dashpkc_bls_id* ids, size_t n, dashpkc_bls24_sk* out
);

/**
 * Evaluates the polynomial with coefficients @p pks at @p id in G2.
 *
 * @param[in]  pks @p n public keys, constant term first.
 * @param[in]  n   The number of keys, at least two.
 * @param[in]  id  The nonzero participant id.
 * @param[out] out The participant's public key share.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls24_pk_derive_share(
  const dashpkc_bls24_pk* pks, size_t n, const dashpkc_bls_id* id, dashpkc_bls24_pk* out
);

/**
 * Interpolates public key shares back to the constant term in G2.
 *
 * @param[in]  pks @p n public key shares.
 * @param[in]  ids The @p n distinct, nonzero participant ids, in the order of
 *                 @p pks.
 * @param[in]  n   The number of shares, at least two.
 * @param[out] out The recovered public key.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls24_pk_recover_shares(
  const dashpkc_bls24_pk* pks, const dashpkc_bls_id* ids, size_t n, dashpkc_bls24_pk* out
);

/**
 * Evaluates the polynomial with coefficients @p sigs at @p id in G1. When
 * every signature covers one message, the result is the signature the
 * matching secret key share makes over it.
 *
 * @param[in]  sigs @p n signatures, constant term first.
 * @param[in]  n    The number of signatures, at least two.
 * @param[in]  id   The nonzero participant id.
 * @param[out] out  The participant's signature share.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls24_sig_derive_share(
  const dashpkc_bls24_sig* sigs, size_t n, const dashpkc_bls_id* id, dashpkc_bls24_sig* out
);

/**
 * Interpolates signature shares back to the constant term in G1.
 *
 * @param[in]  sigs @p n signature shares.
 * @param[in]  ids  The @p n distinct, nonzero participant ids, in the order
 *                  of @p sigs.
 * @param[in]  n    The number of shares, at least two.
 * @param[out] out  The recovered signature.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls24_sig_recover_shares(
  const dashpkc_bls24_sig* sigs, const dashpkc_bls_id* ids, size_t n, dashpkc_bls24_sig* out
);
#if defined(__cplusplus)
}
#endif // defined(__cplusplus)
