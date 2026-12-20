//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#include <dashpay/pkc/bls/error.hpp>
#include <dashpay/pkc/bls24.h>
#include <dashpay/pkc/bls24/public.hpp>
#include <dashpay/pkc/bls24/secret.hpp>
#include <dashpay/pkc/bls24/sign.hpp>

#include <cstdint>
#include <span>

namespace dashpay::pkc {
using _details::BlsFfi;

BlsResult<Bls24SecretKey> Bls24SecretKey::clone() const
{
  return BlsFfi::call<Bls24SecretKey>(dashpkc_bls24_sk_from_bytes, as_bytes().data());
}

BlsResult<Bls24SecretKey> Bls24SecretKey::from_bytes(std::span<const uint8_t, kBls24SkLen> bytes)
{
  return BlsFfi::call<Bls24SecretKey>(dashpkc_bls24_sk_from_bytes, bytes);
}

BlsResult<Bls24SecretKey> Bls24SecretKey::from_ikm(std::span<const uint8_t> ikm)
{
  return BlsFfi::call<Bls24SecretKey>(dashpkc_bls24_sk_from_ikm, ikm);
}

BlsResult<Bls24SecretKey> Bls24SecretKey::generate()
{
  return BlsFfi::call<Bls24SecretKey>(dashpkc_bls24_sk_generate);
}

std::span<const uint8_t> Bls24SecretKey::as_bytes() const
{
  return m_raw ? std::span<const uint8_t>{m_raw->bytes, kBls24SkLen} : std::span<const uint8_t>{};
}

BlsResult<Bls24PublicKey> Bls24SecretKey::public_key() const
{
  return BlsFfi::call<Bls24PublicKey>(dashpkc_bls24_sk_public_key, *this);
}

bool Bls24SecretKey::verify_pubkey(const Bls24PublicKey& pk) const
{
  return BlsFfi::call<void>(dashpkc_bls24_sk_verify_pubkey, *this, pk).has_value();
}
} // namespace dashpay::pkc
