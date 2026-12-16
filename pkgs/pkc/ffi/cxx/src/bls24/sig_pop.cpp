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

namespace dashpay::pkc {
using _details::BlsFfi;

BlsResult<void> Bls24PublicKey::verify_possession(const Bls24Signature& pop) const
{
  return BlsFfi::call<void>(dashpkc_bls24_pk_verify_possession, *this, pop);
}

BlsResult<Bls24Signature> Bls24SecretKey::prove_possession() const
{
  return BlsFfi::call<Bls24Signature>(dashpkc_bls24_sk_prove_possession, *this);
}
} // namespace dashpay::pkc
