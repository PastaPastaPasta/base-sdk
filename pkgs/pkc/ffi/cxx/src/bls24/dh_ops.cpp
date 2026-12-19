//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#include <dashpay/_private/memops.hpp>
#include <dashpay/pkc/bls/error.hpp>
#include <dashpay/pkc/bls24.h>
#include <dashpay/pkc/bls24/encrypt.hpp>
#include <dashpay/pkc/bls24/public.hpp>
#include <dashpay/pkc/bls24/secret.hpp>
#include <dashpay/pkc/bls24/sign.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace dashpay::pkc {
using _details::BlsFfi;
using _private::ffi_byte_strings;
using _private::FfiByteStrings;

namespace {
/**
 * Sizes the length prefix an envelope writes ahead of a field or a count.
 *
 * @param[in] len The length or the count.
 *
 * @return The bytes in the prefix.
 */
constexpr size_t prefix_len(size_t len)
{
  return len <= 0xfc ? 1 : len <= 0xffff ? 3 : len <= 0xffffffff ? 5 : 9;
}

/**
 * Bounds the payloads of an envelope by their count and by the length they
 * encode to, before they are copied.
 *
 * @param[in] payloads The plaintexts or ciphertexts, one per recipient.
 * @param[in] overhead The bytes sealing adds to each payload.
 * @param[in] head     The bytes the envelope encodes ahead of its ciphertexts.
 *
 * @return Nothing, or the failure.
 */
template <typename Payloads>
BlsResult<void> check_payloads(const Payloads& payloads, size_t overhead, size_t head)
{
  if (payloads.size() > kBls24MaxMultiRecipients) {
    return BlsUnexpected{BlsError::IndexTooLarge};
  }
  size_t total{head};
  for (const auto& payload : payloads) {
    const size_t len{payload.size() + overhead};
    if (payload.size() > kBls24MaxEnvelopeLen ||
        total + prefix_len(len) + len > kBls24MaxEnvelopeLen) {
      return BlsUnexpected{BlsError::EnvelopeTooLarge};
    }
    total += prefix_len(len) + len;
  }
  return {};
}

/**
 * Sizes what a multi-recipient envelope encodes ahead of its ciphertexts.
 *
 * @param[in] count The number of recipients.
 *
 * @return The bytes of the ephemeral key and the prefix of the count.
 */
constexpr size_t multi_head(size_t count)
{
  return kBls24PkLen + prefix_len(count);
}
} // namespace

std::span<const uint8_t> Bls24Shared::as_bytes() const
{
  return m_raw ? std::span<const uint8_t>{m_raw->bytes, kBls24SharedLen}
               : std::span<const uint8_t>{};
}

BlsResult<Bls24EsEnvelope>
Bls24EsEnvelope::make(const Bls24PublicKey& ephemeral_pk, std::vector<uint8_t> ciphertext)
{
  return BlsFfi::call<void>(dashpkc_bls24_es_envelope_check, ephemeral_pk, ciphertext).map([&] {
    return Bls24EsEnvelope{ephemeral_pk, std::move(ciphertext)};
  });
}

Bls24EsEnvelope::Bls24EsEnvelope(
  const Bls24PublicKey& ephemeral_pk, std::vector<uint8_t> ciphertext
)
    : m_ephemeral_pk{ephemeral_pk}
    , m_ciphertext{std::move(ciphertext)}
{
}

BlsResult<Bls24EsMultiEnvelope> Bls24EsMultiEnvelope::make(
  const Bls24PublicKey& ephemeral_pk, std::vector<std::vector<uint8_t>> ciphertexts
)
{
  return check_payloads(ciphertexts, /*overhead=*/0, multi_head(ciphertexts.size())).and_then([&] {
    const FfiByteStrings flat{ffi_byte_strings(ciphertexts)};
    return BlsFfi::call<void>(dashpkc_bls24_es_multi_envelope_check, ephemeral_pk, flat).map([&] {
      return Bls24EsMultiEnvelope{ephemeral_pk, std::move(ciphertexts)};
    });
  });
}

std::optional<Bls24EsEnvelope> Bls24EsMultiEnvelope::to_envelope(size_t index) const
{
  if (index >= m_ciphertexts.size()) {
    return std::nullopt;
  }
  return Bls24EsEnvelope{m_ephemeral_pk, m_ciphertexts[index]};
}

Bls24EsMultiEnvelope::Bls24EsMultiEnvelope(
  const Bls24PublicKey& ephemeral_pk, std::vector<std::vector<uint8_t>> ciphertexts
)
    : m_ephemeral_pk{ephemeral_pk}
    , m_ciphertexts{std::move(ciphertexts)}
{
}

BlsResult<Bls24Shared> Bls24SecretKey::dh_exchange(const Bls24PublicKey& peer_pk) const
{
  return BlsFfi::call<Bls24Shared>(dashpkc_bls24_sk_dh_exchange, *this, peer_pk);
}

BlsResult<BlsPlaintext> Bls24SecretKey::decrypt_es_aes256gcm_hkdfsha256(
  const Bls24EsEnvelope& envelope, size_t index, std::span<const uint8_t> aad
) const
{
  const std::vector<uint8_t>& ciphertext{envelope.ciphertext()};
  // An envelope that was moved from holds no tag.
  if (ciphertext.size() < kBls24TagLen) {
    return BlsUnexpected{BlsError::InvalidCiphertextLength};
  }
  BlsPlaintext out(ciphertext.size() - kBls24TagLen);
  const auto fn = dashpkc_bls24_sk_decrypt_es_aes256gcm_hkdfsha256;
  return BlsFfi::call<void>(fn, *this, envelope.ephemeral_pk(), ciphertext, index, aad, out.data())
    .map([&] { return std::move(out); });
}

BlsResult<BlsPlaintext> Bls24SecretKey::decrypt_multi_es_aes256gcm_hkdfsha256(
  const Bls24EsMultiEnvelope& envelope, size_t index, std::span<const uint8_t> aad
) const
{
  // The recipient's ciphertext opens as an envelope of its own at its index.
  const std::optional<Bls24EsEnvelope> lifted{envelope.to_envelope(index)};
  return lifted ? decrypt_es_aes256gcm_hkdfsha256(*lifted, index, aad)
                : BlsUnexpected{BlsError::IndexOutOfRange};
}

BlsResult<Bls24EsEnvelope> Bls24PublicKey::encrypt_es_aes256gcm_hkdfsha256(
  std::span<const uint8_t> plaintext, std::span<const uint8_t> aad
) const
{
  if (const auto bounded = check_payloads(std::array{plaintext}, kBls24TagLen, kBls24PkLen);
      !bounded) {
    return BlsUnexpected{bounded.error()};
  }
  Bls24PublicKey ephemeral_pk;
  std::vector<uint8_t> ciphertext(plaintext.size() + kBls24TagLen);
  const auto fn = dashpkc_bls24_pk_encrypt_es_aes256gcm_hkdfsha256;
  return BlsFfi::call<void>(fn, *this, plaintext, aad, &ephemeral_pk.m_raw, ciphertext.data())
    .map([&] { return Bls24EsEnvelope{ephemeral_pk, std::move(ciphertext)}; });
}

BlsResult<Bls24EsMultiEnvelope> Bls24PublicKey::encrypt_multi_es_aes256gcm_hkdfsha256(
  std::span<const Bls24PublicKey> recipients,
  std::span<const std::span<const uint8_t>> plaintexts,
  std::span<const uint8_t> aad
)
{
  if (plaintexts.size() != recipients.size()) {
    return BlsUnexpected{BlsError::CountMismatch};
  }
  if (const auto bounded = check_payloads(plaintexts, kBls24TagLen, multi_head(plaintexts.size()));
      !bounded) {
    return BlsUnexpected{bounded.error()};
  }
  const FfiByteStrings flat{ffi_byte_strings(plaintexts)};
  const std::vector<size_t>& lens{flat.lens};
  Bls24PublicKey ephemeral_pk;
  std::vector<uint8_t> sealed(flat.bytes.size() + lens.size() * kBls24TagLen);
  const auto fn = dashpkc_bls24_pk_encrypt_multi_es_aes256gcm_hkdfsha256;
  return BlsFfi::call<void>(fn, recipients, flat, aad, &ephemeral_pk.m_raw, sealed.data()).map([&] {
    // Each ciphertext is its plaintext and a tag.
    std::vector<std::vector<uint8_t>> ciphertexts;
    ciphertexts.reserve(lens.size());
    auto at = sealed.cbegin();
    for (const size_t len : lens) {
      const auto end = at + static_cast<std::ptrdiff_t>(len + kBls24TagLen);
      ciphertexts.emplace_back(at, end);
      at = end;
    }
    return Bls24EsMultiEnvelope{ephemeral_pk, std::move(ciphertexts)};
  });
}
} // namespace dashpay::pkc
