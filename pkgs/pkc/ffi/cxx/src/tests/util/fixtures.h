//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

#include <dashpay/pkc.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <iterator>
#include <utility>
#include <vector>

using dashpay::pkc::Bls24PublicKey;
using dashpay::pkc::Bls24SecretKey;
using dashpay::pkc::Bls24Signature;
using dashpay::pkc::BlsError;
using dashpay::pkc::BlsResult;
using dashpay::pkc::BlsShareId;
using dashpay::pkc::kBls24DigestLen;
using dashpay::pkc::kBls24PkLen;
using dashpay::pkc::kBls24SigLen;
using dashpay::pkc::kBls24SkLen;
using dashpay::pkc::kBlsIdLen;

/** A digest the digest operations take. */
using Digest = std::array<uint8_t, kBls24DigestLen>;
/** A tweak, a big-endian integer below the group order. */
using Tweak = std::array<uint8_t, kBls24SkLen>;

/**
 * Builds the secret key of a small scalar.
 *
 * @param[in] scalar The nonzero scalar.
 *
 * @return The key.
 */
inline Bls24SecretKey key_of(uint8_t scalar)
{
  std::array<uint8_t, kBls24SkLen> bytes{};
  bytes.back() = scalar;
  return Bls24SecretKey::from_bytes(bytes).value();
}

/**
 * Builds a secret key and moves it away.
 *
 * @return The key that was moved from, which holds nothing.
 */
inline Bls24SecretKey moved_from_key()
{
  Bls24SecretKey sk{key_of(1)};
  const Bls24SecretKey taken{std::move(sk)};
  // NOLINTNEXTLINE(bugprone-use-after-move,clang-analyzer-cplusplus.Move)
  return sk;
}

/**
 * Builds the secret keys of small scalars.
 *
 * @param[in] scalars The nonzero scalars.
 *
 * @return The keys, in the order of the scalars.
 */
inline std::vector<Bls24SecretKey> keys_of(std::initializer_list<uint8_t> scalars)
{
  std::vector<Bls24SecretKey> sks;
  sks.reserve(scalars.size());
  std::ranges::transform(scalars, std::back_inserter(sks), key_of);
  return sks;
}

/**
 * Builds the participant id of a small integer.
 *
 * @param[in] id The integer.
 *
 * @return The id.
 */
inline BlsShareId share_id(uint8_t id)
{
  std::array<uint8_t, kBlsIdLen> bytes{};
  bytes.back() = id;
  return BlsShareId{bytes};
}

/**
 * Builds a digest filled with one byte.
 *
 * @param[in] fill The byte.
 *
 * @return The digest.
 */
inline Digest digest_of(uint8_t fill)
{
  Digest digest{};
  digest.fill(fill);
  return digest;
}

/**
 * Tells a failure of one kind from a value or another failure.
 *
 * @param[in] result The result.
 * @param[in] error  The failure expected.
 *
 * @return True when the result holds the failure.
 */
template <typename T>
bool fails(const BlsResult<T>& result, BlsError error)
{
  return !result && result.error() == error;
}
