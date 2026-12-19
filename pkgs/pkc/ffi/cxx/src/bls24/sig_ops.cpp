//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#include <dashpay/pkc/bls/error.hpp>
#include <dashpay/pkc/bls24.h>
#include <dashpay/pkc/bls24/sign.hpp>

#include <array>
#include <cstdint>
#include <span>

namespace dashpay::pkc {
using _details::BlsFfi;

BlsResult<Bls24Signature> Bls24Signature::from_bytes(std::span<const uint8_t, kBls24SigLen> bytes)
{
  return BlsFfi::call<Bls24Signature>(dashpkc_bls24_sig_from_bytes, bytes);
}

std::array<uint8_t, kBls24SigLen> Bls24Signature::to_bytes() const
{
  return std::to_array(m_raw.bytes);
}
} // namespace dashpay::pkc
