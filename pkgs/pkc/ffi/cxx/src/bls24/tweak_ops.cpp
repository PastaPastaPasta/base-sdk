//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#include <dashpay/pkc/bls/error.hpp>
#include <dashpay/pkc/bls24.h>
#include <dashpay/pkc/bls24/public.hpp>
#include <dashpay/pkc/bls24/secret.hpp>

#include <array>
#include <cstdint>

namespace dashpay::pkc {
using _details::BlsFfi;

BlsResult<Bls24PublicKey>
Bls24PublicKey::add_tweak(const std::array<uint8_t, kBls24SkLen>& tweak) const
{
  return BlsFfi::call<Bls24PublicKey>(dashpkc_bls24_pk_add_tweak, *this, tweak);
}

BlsResult<Bls24PublicKey>
Bls24PublicKey::mul_tweak(const std::array<uint8_t, kBls24SkLen>& tweak) const
{
  return BlsFfi::call<Bls24PublicKey>(dashpkc_bls24_pk_mul_tweak, *this, tweak);
}

BlsResult<Bls24PublicKey> Bls24PublicKey::negate() const
{
  return BlsFfi::call<Bls24PublicKey>(dashpkc_bls24_pk_negate, *this);
}

BlsResult<Bls24SecretKey>
Bls24SecretKey::add_tweak(const std::array<uint8_t, kBls24SkLen>& tweak) const
{
  return BlsFfi::call<Bls24SecretKey>(dashpkc_bls24_sk_add_tweak, *this, tweak);
}

BlsResult<Bls24SecretKey>
Bls24SecretKey::mul_tweak(const std::array<uint8_t, kBls24SkLen>& tweak) const
{
  return BlsFfi::call<Bls24SecretKey>(dashpkc_bls24_sk_mul_tweak, *this, tweak);
}

BlsResult<Bls24SecretKey> Bls24SecretKey::negate() const
{
  return BlsFfi::call<Bls24SecretKey>(dashpkc_bls24_sk_negate, *this);
}
} // namespace dashpay::pkc
