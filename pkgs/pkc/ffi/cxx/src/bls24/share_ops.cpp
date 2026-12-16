//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#include "bls/shares.h"

#include <dashpay/pkc/bls/error.hpp>
#include <dashpay/pkc/bls24.h>
#include <dashpay/pkc/bls24/public.hpp>
#include <dashpay/pkc/bls24/secret.hpp>
#include <dashpay/pkc/bls24/sign.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

namespace dashpay::pkc {
using _details::BlsFfi;

BlsResult<Bls24Signature>
Bls24Signature::derive_share(std::span<const Bls24Signature> master_sigs, const BlsShareId& id)
{
  return BlsFfi::call<Bls24Signature>(dashpkc_bls24_sig_derive_share, master_sigs, id);
}

BlsResult<Bls24PublicKey>
Bls24PublicKey::derive_share(std::span<const Bls24PublicKey> master_pks, const BlsShareId& id)
{
  return BlsFfi::call<Bls24PublicKey>(dashpkc_bls24_pk_derive_share, master_pks, id);
}

BlsResult<Bls24SecretKey>
Bls24SecretKey::derive_share(std::span<const Bls24SecretKey> master_sks, const BlsShareId& id)
{
  return BlsFfi::raws(master_sks).and_then([&](const auto& raw) {
    return BlsFfi::call<Bls24SecretKey>(dashpkc_bls24_sk_derive_share, raw, id);
  });
}

BlsResult<Bls24SigShare>
Bls24SkShare::sign_digest(const std::array<uint8_t, kBls24DigestLen>& digest) const
{
  return m_value.sign_digest(digest).map([&](const Bls24Signature& sig) {
    return Bls24SigShare{m_id, sig};
  });
}

BlsResult<Bls24SigShare> Bls24SkShare::sign_message(std::span<const uint8_t> msg) const
{
  return m_value.sign_message(msg).map([&](const Bls24Signature& sig) {
    return Bls24SigShare{m_id, sig};
  });
}

BlsResult<Bls24Signature> Bls24Signature::recover_shares(std::span<const Bls24SigShare> shares)
{
  return bls_recover(dashpkc_bls24_sig_recover_shares, shares, &Bls24SigShare::signature);
}

BlsResult<Bls24PublicKey> Bls24PublicKey::recover_shares(std::span<const Bls24PkShare> shares)
{
  return bls_recover(dashpkc_bls24_pk_recover_shares, shares, &Bls24PkShare::public_key);
}

BlsResult<Bls24SecretKey> Bls24SecretKey::recover_shares(std::span<const Bls24SkShare> shares)
{
  return bls_recover(dashpkc_bls24_sk_recover_shares, shares, &Bls24SkShare::secret_key);
}

BlsResult<std::vector<Bls24SkShare>>
Bls24SecretKey::split(size_t threshold, std::span<const BlsShareId> ids) const
{
  _private::FfiVector<dashpkc_bls24_sk> raw(ids.size());
  return BlsFfi::call<void>(dashpkc_bls24_sk_split, *this, threshold, ids, raw.data()).map([&] {
    std::vector<Bls24SkShare> shares;
    shares.reserve(raw.size());
    for (size_t i{0}; i < raw.size(); ++i) {
      Bls24SecretKey sk;
      *sk.m_raw = raw[i];
      shares.emplace_back(ids[i], std::move(sk));
    }
    return shares;
  });
}
} // namespace dashpay::pkc
