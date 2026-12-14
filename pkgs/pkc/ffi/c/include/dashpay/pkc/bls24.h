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
#define DASHPKC_BLS24_SK_SIZE              52
/** Bytes in a compressed public key, a point in G2. */
#define DASHPKC_BLS24_PK_SIZE              256
/** Bytes in a compressed signature, a point in G1. */
#define DASHPKC_BLS24_SIG_SIZE             64
/** Bytes in a digest the digest operations take. */
#define DASHPKC_BLS24_DIGEST_SIZE          32
/** Bytes in a Diffie-Hellman shared key, a compressed point in G2. */
#define DASHPKC_BLS24_SHARED_SIZE          256
/** Bytes in the tag closing each ciphertext. */
#define DASHPKC_BLS24_TAG_SIZE             16
/** Recipients a multi-recipient envelope holds at most. */
#define DASHPKC_BLS24_MAX_MULTI_RECIPIENTS 2048
/** Bytes an envelope encodes to at most, every prefix and tag included. */
#define DASHPKC_BLS24_MAX_ENVELOPE_SIZE    33554432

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

/** A Diffie-Hellman shared key. */
typedef struct dashpkc_bls24_shared {
  uint8_t bytes[DASHPKC_BLS24_SHARED_SIZE];
} dashpkc_bls24_shared;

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

/**
 * Computes the Diffie-Hellman shared key of a secret key and a peer's public
 * key.
 *
 * @param[in]  sk   The secret key.
 * @param[in]  peer The peer's public key.
 * @param[out] out  The shared key.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls24_sk_dh_exchange(
  const dashpkc_bls24_sk* sk, const dashpkc_bls24_pk* peer, dashpkc_bls24_shared* out
);

/**
 * Zeroes a shared key with writes the compiler cannot elide, unlike memset.
 *
 * @param[in,out] shared The key to zero, or NULL for no effect.
 */
DASHPAY_EXPORT void dashpkc_bls24_shared_zeroize(dashpkc_bls24_shared* shared);

/**
 * Checks that an ephemeral key and a ciphertext form an envelope.
 *
 * @param[in] eph The ephemeral public key.
 * @param[in] ct  The ciphertext, NULL only when @p len is zero.
 * @param[in] len The length of @p ct.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status
dashpkc_bls24_es_envelope_check(const dashpkc_bls24_pk* eph, const uint8_t* ct, size_t len);

/**
 * Checks that an ephemeral key and one ciphertext per recipient form a
 * multi-recipient envelope.
 *
 * @param[in] eph  The ephemeral public key.
 * @param[in] cts  The @p n ciphertexts laid end to end.
 * @param[in] lens The length of each ciphertext.
 * @param[in] n    The number of ciphertexts.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls24_es_multi_envelope_check(
  const dashpkc_bls24_pk* eph, const uint8_t* cts, const size_t* lens, size_t n
);

/**
 * Encrypts a plaintext to one recipient under a fresh ephemeral key, with
 * AES-256-GCM keyed by HKDF-SHA256, authenticating associated data alongside
 * it. The ephemeral key draws from the operating system's random source, and
 * the process aborts when the source fails.
 *
 * The envelope decrypts at recipient index 0. @p eph_out and @p ct_out are
 * disjoint, and an overlap between them returns
 * DASHPKC_ERR_FFI_INVALID_INPUT before either is written.
 *
 * @param[in]  pk      The recipient's public key.
 * @param[in]  pt      The plaintext, NULL only when @p len is zero.
 * @param[in]  len     The length of @p pt.
 * @param[in]  aad     The associated data, NULL only when @p aad_len is zero.
 * @param[in]  aad_len The length of @p aad.
 * @param[out] eph_out The ephemeral public key.
 * @param[out] ct_out  @p len plus DASHPKC_BLS24_TAG_SIZE bytes for the
 *                     ciphertext.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls24_pk_encrypt_es_aes256gcm_hkdfsha256(
  const dashpkc_bls24_pk* pk,
  const uint8_t* pt,
  size_t len,
  const uint8_t* aad,
  size_t aad_len,
  dashpkc_bls24_pk* eph_out,
  uint8_t* ct_out
);

/**
 * Encrypts one plaintext per recipient under a single fresh ephemeral key, as
 * dashpkc_bls24_pk_encrypt_es_aes256gcm_hkdfsha256 does for one.
 *
 * Recipient i's ciphertext is bound to index i, so a recipient listed twice
 * gets two keys. @p eph_out and @p cts_out are disjoint, and an overlap between
 * them returns DASHPKC_ERR_FFI_INVALID_INPUT before either is written.
 *
 * @param[in]  recipients   @p n_recipients public keys.
 * @param[in]  n_recipients The number of recipients.
 * @param[in]  pts          The @p n_pts plaintexts laid end to end.
 * @param[in]  pt_lens      The length of each plaintext.
 * @param[in]  n_pts        The number of plaintexts.
 * @param[in]  aad          The associated data, NULL only when @p aad_len is
 *                          zero.
 * @param[in]  aad_len      The length of @p aad.
 * @param[out] eph_out      The ephemeral public key.
 * @param[out] cts_out      The ciphertexts laid end to end, each its
 *                          plaintext's length plus DASHPKC_BLS24_TAG_SIZE
 *                          bytes.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status
dashpkc_bls24_pk_encrypt_multi_es_aes256gcm_hkdfsha256(
  const dashpkc_bls24_pk* recipients,
  size_t n_recipients,
  const uint8_t* pts,
  const size_t* pt_lens,
  size_t n_pts,
  const uint8_t* aad,
  size_t aad_len,
  dashpkc_bls24_pk* eph_out,
  uint8_t* cts_out
);

/**
 * Decrypts an envelope, checking associated data alongside it.
 *
 * @param[in]  sk      The recipient's secret key.
 * @param[in]  eph     The envelope's ephemeral public key.
 * @param[in]  ct      The envelope's ciphertext.
 * @param[in]  len     The length of @p ct.
 * @param[in]  index   0 for a standalone envelope, or the recipient index of
 *                     one lifted out of a multi-recipient envelope.
 * @param[in]  aad     The associated data, NULL only when @p aad_len is zero.
 * @param[in]  aad_len The length of @p aad.
 * @param[out] pt_out  @p len less DASHPKC_BLS24_TAG_SIZE bytes for the
 *                     plaintext, NULL only when that is zero.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls24_sk_decrypt_es_aes256gcm_hkdfsha256(
  const dashpkc_bls24_sk* sk,
  const dashpkc_bls24_pk* eph,
  const uint8_t* ct,
  size_t len,
  size_t index,
  const uint8_t* aad,
  size_t aad_len,
  uint8_t* pt_out
);

/**
 * Decrypts one recipient's ciphertext out of a multi-recipient envelope,
 * checking associated data alongside it.
 *
 * @param[in]  sk      The recipient's secret key.
 * @param[in]  eph     The envelope's ephemeral public key.
 * @param[in]  cts     The envelope's @p n ciphertexts laid end to end.
 * @param[in]  lens    The length of each ciphertext.
 * @param[in]  n       The number of ciphertexts.
 * @param[in]  index   The recipient index.
 * @param[in]  aad     The associated data, NULL only when @p aad_len is zero.
 * @param[in]  aad_len The length of @p aad.
 * @param[out] pt_out  The length of ciphertext @p index less
 *                     DASHPKC_BLS24_TAG_SIZE bytes for the plaintext, NULL
 *                     only when that is zero.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status
dashpkc_bls24_sk_decrypt_multi_es_aes256gcm_hkdfsha256(
  const dashpkc_bls24_sk* sk,
  const dashpkc_bls24_pk* eph,
  const uint8_t* cts,
  const size_t* lens,
  size_t n,
  size_t index,
  const uint8_t* aad,
  size_t aad_len,
  uint8_t* pt_out
);
#if defined(__cplusplus)
}
#endif // defined(__cplusplus)
