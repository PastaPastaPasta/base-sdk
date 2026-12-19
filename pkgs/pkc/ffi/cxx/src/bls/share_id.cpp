//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#include <dashpay/pkc/bls/share_id.hpp>

#include <cstdint>
#include <cstring>
#include <span>

namespace dashpay::pkc {
BlsShareId::BlsShareId(std::span<const uint8_t, kBlsIdLen> bytes)
{
  std::memcpy(m_raw.bytes, bytes.data(), kBlsIdLen);
}

std::span<const uint8_t> BlsShareId::as_bytes() const
{
  return std::span<const uint8_t>{m_raw.bytes, kBlsIdLen};
}
} // namespace dashpay::pkc
