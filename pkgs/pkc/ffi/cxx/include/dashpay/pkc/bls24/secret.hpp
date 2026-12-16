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
#include <dashpay/pkc/bls24/public.hpp>
#include <dashpay/pkc/bls24/sign.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace dashpay::pkc {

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

private:
  /**
   * Lays copies of secret keys end to end.
   *
   * @param[in] sks The secret keys.
   *
   * @return The copies as the C interface takes a list of them, or the failure.
   */
  static BlsResult<_private::FfiVector<dashpkc_bls24_sk>> raws(std::span<const Bls24SecretKey> sks);
};
} // namespace dashpay::pkc
