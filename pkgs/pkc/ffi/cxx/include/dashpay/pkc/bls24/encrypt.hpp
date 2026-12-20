//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

#include <dashpay/_private/allocators.h>
#include <dashpay/pkc/bls/error.hpp>
#include <dashpay/pkc/bls24.h>
#include <dashpay/pkc/bls24/public.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace dashpay::pkc {
/** Bytes in a Diffie-Hellman shared key. */
inline constexpr size_t kBls24SharedLen{DASHPKC_BLS24_SHARED_SIZE};

/** Bytes in the tag closing each ciphertext. */
inline constexpr size_t kBls24TagLen{DASHPKC_BLS24_TAG_SIZE};

/** Recipients a multi-recipient envelope holds at most. */
inline constexpr size_t kBls24MaxMultiRecipients{DASHPKC_BLS24_MAX_MULTI_RECIPIENTS};

/** Bytes an envelope encodes to at most, every prefix and tag included. */
inline constexpr size_t kBls24MaxEnvelopeLen{DASHPKC_BLS24_MAX_ENVELOPE_SIZE};

/** A decrypted plaintext. */
using BlsPlaintext = _private::FfiVector<uint8_t>;

/** A Diffie-Hellman shared key. A key that was moved from holds nothing. */
class Bls24Shared
{
  friend _details::BlsFfi;

private:
  //! Shared secret, managed by library
  _private::FfiBox<dashpkc_bls24_shared> m_raw{_private::ffi_box<dashpkc_bls24_shared>()};

public:
  Bls24Shared(const Bls24Shared&) = delete;
  Bls24Shared& operator=(const Bls24Shared&) = delete;
  Bls24Shared(Bls24Shared&&) = default;
  Bls24Shared& operator=(Bls24Shared&&) = default;

private:
  Bls24Shared() = default;

public:
  /**
   * Borrows the encoding.
   *
   * @return The compressed point.
   */
  [[nodiscard]] std::span<const uint8_t> as_bytes() const DASHPAY_LIFETIMEBOUND;
};

/** An ephemeral key and the ciphertext it keys, for one recipient. */
class Bls24EsEnvelope
{
  friend class Bls24EsMultiEnvelope;
  friend class Bls24PublicKey;

private:
  //! The sender's one-time public key.
  Bls24PublicKey m_ephemeral_pk;

  //! The ciphertext with its tag.
  std::vector<uint8_t> m_ciphertext{};

private:
  Bls24EsEnvelope(const Bls24PublicKey& ephemeral_pk, std::vector<uint8_t> ciphertext);

public:
  /**
   * Checks that an ephemeral key and a ciphertext form an envelope.
   *
   * @param[in] ephemeral_pk The ephemeral public key.
   * @param[in] ciphertext   The ciphertext, tag included.
   *
   * @return The envelope, or the failure.
   */
  static BlsResult<Bls24EsEnvelope>
  make(const Bls24PublicKey& ephemeral_pk, std::vector<uint8_t> ciphertext);

  /** @return A borrow of the ephemeral public key. */
  [[nodiscard]] const Bls24PublicKey& ephemeral_pk() const DASHPAY_LIFETIMEBOUND
  {
    return m_ephemeral_pk;
  }

  /** @return A borrow of the ciphertext, tag included. */
  [[nodiscard]] const std::vector<uint8_t>& ciphertext() const DASHPAY_LIFETIMEBOUND
  {
    return m_ciphertext;
  }
};

/** An ephemeral key and one ciphertext per recipient, bound to its index. */
class Bls24EsMultiEnvelope
{
  friend class Bls24PublicKey;

private:
  //! The sender's one-time public key.
  Bls24PublicKey m_ephemeral_pk;

  //! One ciphertext with its tag per recipient.
  std::vector<std::vector<uint8_t>> m_ciphertexts{};

private:
  Bls24EsMultiEnvelope(
    const Bls24PublicKey& ephemeral_pk, std::vector<std::vector<uint8_t>> ciphertexts
  );

public:
  /**
   * Checks that an ephemeral key and one ciphertext per recipient form an
   * envelope.
   *
   * @param[in] ephemeral_pk The ephemeral public key.
   * @param[in] ciphertexts  The ciphertexts, tags included.
   *
   * @return The envelope, or the failure.
   */
  static BlsResult<Bls24EsMultiEnvelope>
  make(const Bls24PublicKey& ephemeral_pk, std::vector<std::vector<uint8_t>> ciphertexts);

  /** @return A borrow of the ephemeral public key. */
  [[nodiscard]] const Bls24PublicKey& ephemeral_pk() const DASHPAY_LIFETIMEBOUND
  {
    return m_ephemeral_pk;
  }

  /** @return A borrow of the ciphertexts, one per recipient, tags included. */
  [[nodiscard]] const std::vector<std::vector<uint8_t>>& ciphertexts() const DASHPAY_LIFETIMEBOUND
  {
    return m_ciphertexts;
  }

  /**
   * Lifts one recipient's ciphertext into an envelope of its own, which
   * decrypts at that recipient's index.
   *
   * @param[in] index The recipient index.
   *
   * @return The envelope, or nothing for an index past the last recipient.
   */
  [[nodiscard]] std::optional<Bls24EsEnvelope> to_envelope(size_t index) const;
};
} // namespace dashpay::pkc
