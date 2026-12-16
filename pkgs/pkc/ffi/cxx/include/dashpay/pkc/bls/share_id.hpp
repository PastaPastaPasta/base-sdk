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
#include <utility>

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

namespace _details {
/** A participant's share of a value, beside the participant's id. */
template <typename T>
class BlsShare
{
protected:
  //! The participant the share belongs to.
  BlsShareId m_id;

  //! The participant's share of the value.
  T m_value;

public:
  /**
   * Pairs a share with its participant.
   *
   * @param[in] id    The participant id.
   * @param[in] value The share, which the pair takes over.
   */
  BlsShare(const BlsShareId& id, T value)
      : m_id{id}
      , m_value{std::move(value)}
  {
  }

public:
  /** @return A borrow of the participant id. */
  [[nodiscard]] const BlsShareId& id() const DASHPAY_LIFETIMEBOUND { return m_id; }
};
} // namespace _details
} // namespace dashpay::pkc
