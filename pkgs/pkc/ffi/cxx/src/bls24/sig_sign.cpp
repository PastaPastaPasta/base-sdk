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

#include <array>
#include <cstdint>
#include <span>

namespace dashpay::pkc {
using _details::BlsFfi;

BlsResult<Bls24Signature>
Bls24SecretKey::sign_digest(const std::array<uint8_t, kBls24DigestLen>& digest) const
{
  return BlsFfi::call<Bls24Signature>(dashpkc_bls24_sk_sign_digest, *this, digest);
}

BlsResult<Bls24Signature> Bls24SecretKey::sign_message(std::span<const uint8_t> msg) const
{
  return BlsFfi::call<Bls24Signature>(dashpkc_bls24_sk_sign_message, *this, msg);
}

BlsResult<void> Bls24PublicKey::verify_digest(
  const std::array<uint8_t, kBls24DigestLen>& digest, const Bls24Signature& sig
) const
{
  return BlsFfi::call<void>(dashpkc_bls24_pk_verify_digest, *this, digest, sig);
}

BlsResult<void>
Bls24PublicKey::verify_message(std::span<const uint8_t> msg, const Bls24Signature& sig) const
{
  return BlsFfi::call<void>(dashpkc_bls24_pk_verify_message, *this, msg, sig);
}
} // namespace dashpay::pkc
