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
class Bls24SecretKey;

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
   * Copies the encoding.
   *
   * @return The compressed point.
   */
  [[nodiscard]] std::array<uint8_t, kBls24SigLen> to_bytes() const;
};
} // namespace dashpay::pkc
