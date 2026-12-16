//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

#include <dashpay/_private/allocators.h>
#include <dashpay/pkc/bls/error.hpp>
#include <dashpay/pkc/bls/share_id.hpp>
#include <dashpay/pkc/bls24.h>
#include <dashpay/pkc/bls24/encrypt.hpp>
#include <dashpay/pkc/bls24/public.hpp>
#include <dashpay/pkc/bls24/sign.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace dashpay::pkc {
class Bls24SkShare;

/** A secret key, valid since it parsed. A key that was moved from holds nothing. */
class Bls24SecretKey
{
  friend _details::BlsFfi;

private:
  //! Secret key, managed by library
  _private::FfiBox<dashpkc_bls24_sk> m_raw{_private::ffi_box<dashpkc_bls24_sk>()};

public:
  Bls24SecretKey(const Bls24SecretKey&) = delete;
  Bls24SecretKey& operator=(const Bls24SecretKey&) = delete;
  Bls24SecretKey(Bls24SecretKey&&) = default;
  Bls24SecretKey& operator=(Bls24SecretKey&&) = default;

private:
  Bls24SecretKey() = default;

public:
  /**
   * Copies the key into memory of its own.
   *
   * @return The copy, or the failure.
   */
  BlsResult<Bls24SecretKey> clone() const;

  /**
   * Parses a secret key.
   *
   * @param[in] bytes A nonzero big-endian integer below the group order.
   *
   * @return The key, or the failure.
   */
  static BlsResult<Bls24SecretKey> from_bytes(std::span<const uint8_t, kBls24SkLen> bytes);

  /**
   * Derives a secret key by KeyGen.
   *
   * @param[in] ikm The input keying material, of at least 32 bytes.
   *
   * @return The key, or the failure.
   */
  static BlsResult<Bls24SecretKey> from_ikm(std::span<const uint8_t> ikm);

  /**
   * Generates a secret key from the operating system's random source. The
   * process aborts when the source fails.
   *
   * @return The key, or the failure.
   */
  static BlsResult<Bls24SecretKey> generate();

  /**
   * Sums secret keys, modulo the group order.
   *
   * @param[in] sks The keys.
   *
   * @return The sum, or the failure.
   */
  static BlsResult<Bls24SecretKey> aggregate(std::span<const Bls24SecretKey> sks);

  /**
   * Evaluates the polynomial with secret keys for coefficients at an id.
   *
   * @param[in] master_sks The coefficients, constant term first.
   * @param[in] id         The nonzero participant id.
   *
   * @return The participant's secret key share, or the failure.
   */
  static BlsResult<Bls24SecretKey>
  derive_share(std::span<const Bls24SecretKey> master_sks, const BlsShareId& id);

  /**
   * Interpolates secret key shares back to the constant term. Two or more
   * shares yield a key, so compare its public key against a trusted one.
   *
   * @param[in] shares The shares, of distinct and nonzero ids.
   *
   * @return The recovered key, or the failure.
   */
  static BlsResult<Bls24SecretKey> recover_shares(std::span<const Bls24SkShare> shares);

  /**
   * Borrows the encoding.
   *
   * @return The big-endian scalar.
   */
  [[nodiscard]] std::span<const uint8_t> as_bytes() const DASHPAY_LIFETIMEBOUND;

  /**
   * Derives the public key.
   *
   * @return The public key of this key, or the failure.
   */
  BlsResult<Bls24PublicKey> public_key() const;

  /**
   * Checks that a public key belongs to this key.
   *
   * @param[in] pk The public key to check.
   *
   * @return True when the key belongs.
   */
  [[nodiscard]] bool verify_pubkey(const Bls24PublicKey& pk) const;

  /**
   * Signs a digest.
   *
   * @param[in] digest The digest.
   *
   * @return The signature, or the failure.
   */
  BlsResult<Bls24Signature> sign_digest(const std::array<uint8_t, kBls24DigestLen>& digest) const;

  /**
   * Signs a message of any length, hashed to the curve.
   *
   * @param[in] msg The message.
   *
   * @return The signature, or the failure.
   */
  BlsResult<Bls24Signature> sign_message(std::span<const uint8_t> msg) const;

  /**
   * Proves possession of this key by signing its public key.
   *
   * @return The proof, or the failure.
   */
  BlsResult<Bls24Signature> prove_possession() const;

  /**
   * Adds a tweak to this key, modulo the group order.
   *
   * @param[in] tweak The tweak.
   *
   * @return The sum, or the failure.
   */
  BlsResult<Bls24SecretKey> add_tweak(const std::array<uint8_t, kBls24SkLen>& tweak) const;

  /**
   * Multiplies this key by a tweak, modulo the group order.
   *
   * @param[in] tweak The nonzero tweak.
   *
   * @return The product, or the failure.
   */
  BlsResult<Bls24SecretKey> mul_tweak(const std::array<uint8_t, kBls24SkLen>& tweak) const;

  /**
   * Negates this key, modulo the group order.
   *
   * @return The negation, or the failure.
   */
  BlsResult<Bls24SecretKey> negate() const;

  /**
   * Splits this key into one share per participant. The polynomial draws from
   * the operating system's random source, and the process aborts when the
   * source fails.
   *
   * @param[in] threshold The number of shares that recover this key, at least
   *                      two and at most the number of ids.
   * @param[in] ids       The distinct, nonzero participant ids.
   *
   * @return The shares in the order of the ids, or the failure.
   */
  BlsResult<std::vector<Bls24SkShare>>
  split(size_t threshold, std::span<const BlsShareId> ids) const;

  /**
   * Computes the Diffie-Hellman shared key with a peer.
   *
   * @param[in] peer_pk The peer's public key.
   *
   * @return The shared key, or the failure.
   */
  BlsResult<Bls24Shared> dh_exchange(const Bls24PublicKey& peer_pk) const;

  /**
   * Decrypts an envelope, checking associated data alongside it.
   *
   * @param[in] envelope The envelope.
   * @param[in] index    0 for a standalone envelope, or the recipient index
   *                     of one lifted out of a multi-recipient envelope.
   * @param[in] aad      The associated data.
   *
   * @return The plaintext, or the failure.
   */
  BlsResult<BlsPlaintext> decrypt_es_aes256gcm_hkdfsha256(
    const Bls24EsEnvelope& envelope, size_t index, std::span<const uint8_t> aad
  ) const;

  /**
   * Decrypts one recipient's ciphertext out of a multi-recipient envelope,
   * checking associated data alongside it.
   *
   * @param[in] envelope The envelope.
   * @param[in] index    The recipient index.
   * @param[in] aad      The associated data.
   *
   * @return The plaintext, or the failure.
   */
  BlsResult<BlsPlaintext> decrypt_multi_es_aes256gcm_hkdfsha256(
    const Bls24EsMultiEnvelope& envelope, size_t index, std::span<const uint8_t> aad
  ) const;
};

/** A participant's share of a secret key. */
class Bls24SkShare : public _details::BlsShare<Bls24SecretKey>
{
public:
  using BlsShare::BlsShare;

  Bls24SkShare(const Bls24SkShare&) = delete;
  Bls24SkShare& operator=(const Bls24SkShare&) = delete;
  Bls24SkShare(Bls24SkShare&&) = default;
  Bls24SkShare& operator=(Bls24SkShare&&) = default;

public:
  /** @return A borrow of the secret key share. */
  [[nodiscard]] const Bls24SecretKey& secret_key() const DASHPAY_LIFETIMEBOUND { return m_value; }

  /**
   * Signs a digest with the share.
   *
   * @param[in] digest The digest.
   *
   * @return The participant's signature share, or the failure.
   */
  BlsResult<Bls24SigShare> sign_digest(const std::array<uint8_t, kBls24DigestLen>& digest) const;

  /**
   * Signs a message with the share.
   *
   * @param[in] msg The message.
   *
   * @return The participant's signature share, or the failure.
   */
  BlsResult<Bls24SigShare> sign_message(std::span<const uint8_t> msg) const;
};
} // namespace dashpay::pkc
