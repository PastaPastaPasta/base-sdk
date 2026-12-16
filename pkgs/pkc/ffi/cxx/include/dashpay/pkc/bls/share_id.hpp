//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

#include <dashpay/pkc/bls.h>
#include <dashpay/pkc/bls/error.hpp>

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <span>

namespace dashpay::pkc {
/** Bytes in a threshold participant id. */
inline constexpr size_t kBlsIdLen{DASHPKC_BLS_ID_SIZE};

/** A threshold participant id, read as a big-endian integer. */
class BlsShareId
{
  friend _details::BlsFfi;

private:
  //! Share ID, managed by library
  dashpkc_bls_id m_raw{};

public:
  /**
   * Wraps the bytes of an id. Zero and repeated ids fail where they are used.
   *
   * @param[in] bytes The id.
   */
  explicit BlsShareId(std::span<const uint8_t, kBlsIdLen> bytes);

public:
  friend bool operator==(const BlsShareId& a, const BlsShareId& b)
  {
    return std::to_array(a.m_raw.bytes) == std::to_array(b.m_raw.bytes);
  }

  friend std::strong_ordering operator<=>(const BlsShareId& a, const BlsShareId& b)
  {
    return std::to_array(a.m_raw.bytes) <=> std::to_array(b.m_raw.bytes);
  }

  /** @return A borrow of the bytes of the id. */
  [[nodiscard]] std::span<const uint8_t> as_bytes() const DASHPAY_LIFETIMEBOUND;
};
} // namespace dashpay::pkc
