//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#include <dashpay/pkc/bls/error.hpp>
#include <dashpay/pkc/bls24.h>
#include <dashpay/pkc/bls24/public.hpp>

#include <array>
#include <cstdint>
#include <span>

namespace dashpay::pkc {
using _details::BlsFfi;

BlsResult<Bls24PublicKey> Bls24PublicKey::from_bytes(std::span<const uint8_t, kBls24PkLen> bytes)
{
  return BlsFfi::call<Bls24PublicKey>(dashpkc_bls24_pk_from_bytes, bytes);
}

std::array<uint8_t, kBls24PkLen> Bls24PublicKey::to_bytes() const
{
  return std::to_array(m_raw.bytes);
}
} // namespace dashpay::pkc
