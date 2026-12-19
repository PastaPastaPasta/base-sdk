//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

#include <dashpay/pkc/bls/error.hpp>
#include <dashpay/pkc/bls/share_id.hpp>
#include <dashpay/pkc/bls24.h>

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <span>

namespace dashpay::pkc {
/** Bytes in a compressed signature, a point in G1. */
inline constexpr size_t kBls24SigLen{DASHPKC_BLS24_SIG_SIZE};

/** Bytes in a digest the digest operations take. */
inline constexpr size_t kBls24DigestLen{DASHPKC_BLS24_DIGEST_SIZE};

class Bls24PublicKey;
class Bls24SigShare;

/** A signature or a proof of possession, valid since it parsed. */
class Bls24Signature
{
  friend _details::BlsFfi;

private:
  //! Signature, managed by library
  dashpkc_bls24_sig m_raw{};

private:
  Bls24Signature() = default;

public:
  friend bool operator==(const Bls24Signature& a, const Bls24Signature& b)
  {
    return std::to_array(a.m_raw.bytes) == std::to_array(b.m_raw.bytes);
  }

  friend std::strong_ordering operator<=>(const Bls24Signature& a, const Bls24Signature& b)
  {
    return std::to_array(a.m_raw.bytes) <=> std::to_array(b.m_raw.bytes);
  }

  /**
   * Parses a signature.
   *
   * @param[in] bytes The compressed point.
   *
   * @return The signature, or the failure.
   */
  static BlsResult<Bls24Signature> from_bytes(std::span<const uint8_t, kBls24SigLen> bytes);

  /**
   * Sums signatures.
   *
   * @param[in] sigs The signatures.
   *
   * @return The sum, or the failure.
   */
  static BlsResult<Bls24Signature> aggregate(std::span<const Bls24Signature> sigs);

  /**
   * Evaluates the polynomial with signatures for coefficients at an id.
   *
   * @param[in] master_sigs The coefficients, constant term first.
   * @param[in] id          The nonzero participant id.
   *
   * @return The participant's signature share, or the failure.
   */
  static BlsResult<Bls24Signature>
  derive_share(std::span<const Bls24Signature> master_sigs, const BlsShareId& id);

  /**
   * Interpolates signature shares back to the constant term. Two or more
   * shares yield a signature, so verify it against a trusted public key.
   *
   * @param[in] shares The shares, of distinct and nonzero ids.
   *
   * @return The recovered signature, or the failure.
   */
  static BlsResult<Bls24Signature> recover_shares(std::span<const Bls24SigShare> shares);

  /**
   * Copies the encoding.
   *
   * @return The compressed point.
   */
  [[nodiscard]] std::array<uint8_t, kBls24SigLen> to_bytes() const;

  /**
   * Subtracts a signature from this aggregate, leaving the aggregate of the
   * rest. Nothing checks that the signature is part of the aggregate.
   *
   * @param[in] other The signature to remove.
   *
   * @return The difference, or the failure.
   */
  BlsResult<Bls24Signature> sub_insecure(const Bls24Signature& other) const;

  /**
   * Verifies this aggregate of signatures, each by one key over the digest at
   * that key's index. Verify each key's proof of possession first.
   *
   * @param[in] digests One digest per key.
   * @param[in] pks     The public keys.
   *
   * @return Nothing when the aggregate verifies, or the failure.
   */
  BlsResult<void> verify_aggregates_digests(
    std::span<const std::array<uint8_t, kBls24DigestLen>> digests,
    std::span<const Bls24PublicKey> pks
  ) const;

  /**
   * Verifies this aggregate of signatures, each by one key over the message
   * at that key's index. Verify each key's proof of possession first.
   *
   * @param[in] msgs One message per key.
   * @param[in] pks  The public keys.
   *
   * @return Nothing when the aggregate verifies, or the failure.
   */
  BlsResult<void> verify_aggregates_messages(
    std::span<const std::span<const uint8_t>> msgs, std::span<const Bls24PublicKey> pks
  ) const;

  /**
   * Verifies this aggregate of signatures, every one over one digest. Only
   * the sum of the keys is bound, so verify each key's proof of possession
   * first.
   *
   * @param[in] digest The digest.
   * @param[in] pks    The public keys.
   *
   * @return Nothing when the aggregate verifies, or the failure.
   */
  BlsResult<void> fast_verify_aggregates_digest(
    const std::array<uint8_t, kBls24DigestLen>& digest, std::span<const Bls24PublicKey> pks
  ) const;

  /**
   * Verifies this aggregate of signatures, every one over one message. Only
   * the sum of the keys is bound, so verify each key's proof of possession
   * first.
   *
   * @param[in] msg The message.
   * @param[in] pks The public keys.
   *
   * @return Nothing when the aggregate verifies, or the failure.
   */
  BlsResult<void> fast_verify_aggregates_message(
    std::span<const uint8_t> msg, std::span<const Bls24PublicKey> pks
  ) const;
};

/** A participant's share of a signature. */
class Bls24SigShare : public _details::BlsShare<Bls24Signature>
{
public:
  using BlsShare::BlsShare;

public:
  /** @return A borrow of the signature share. */
  [[nodiscard]] const Bls24Signature& signature() const DASHPAY_LIFETIMEBOUND { return m_value; }
};
} // namespace dashpay::pkc
