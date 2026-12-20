//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

#include <dashpay/pkc/bls/error.hpp>
#include <dashpay/pkc/bls/share_id.hpp>
#include <dashpay/pkc/bls24.h>
#include <dashpay/pkc/bls24/sign.hpp>

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <span>

namespace dashpay::pkc {
/** Bytes in a compressed public key, a point in G2. */
inline constexpr size_t kBls24PkLen{DASHPKC_BLS24_PK_SIZE};

/** Bytes in a secret key, a big-endian scalar. */
inline constexpr size_t kBls24SkLen{DASHPKC_BLS24_SK_SIZE};

class Bls24EsEnvelope;
class Bls24EsMultiEnvelope;
class Bls24PkShare;

/** A public key, valid since it parsed. */
class Bls24PublicKey
{
  friend _details::BlsFfi;

private:
  //! Public key, managed by library
  dashpkc_bls24_pk m_raw{};

private:
  Bls24PublicKey() = default;

public:
  friend bool operator==(const Bls24PublicKey& a, const Bls24PublicKey& b)
  {
    return std::to_array(a.m_raw.bytes) == std::to_array(b.m_raw.bytes);
  }

  friend std::strong_ordering operator<=>(const Bls24PublicKey& a, const Bls24PublicKey& b)
  {
    return std::to_array(a.m_raw.bytes) <=> std::to_array(b.m_raw.bytes);
  }

  /**
   * Parses a public key.
   *
   * @param[in] bytes The compressed point.
   *
   * @return The key, or the failure.
   */
  static BlsResult<Bls24PublicKey> from_bytes(std::span<const uint8_t, kBls24PkLen> bytes);

  /**
   * Sums public keys. The sum admits rogue keys, so verify each key's proof
   * of possession first.
   *
   * @param[in] pks The keys.
   *
   * @return The sum, or the failure.
   */
  static BlsResult<Bls24PublicKey> aggregate(std::span<const Bls24PublicKey> pks);

  /**
   * Evaluates the polynomial with public keys for coefficients at an id.
   *
   * @param[in] master_pks The coefficients, constant term first.
   * @param[in] id         The nonzero participant id.
   *
   * @return The participant's public key share, or the failure.
   */
  static BlsResult<Bls24PublicKey>
  derive_share(std::span<const Bls24PublicKey> master_pks, const BlsShareId& id);

  /**
   * Interpolates public key shares back to the constant term. Two or more
   * shares yield a key, so compare it against a trusted one.
   *
   * @param[in] shares The shares, of distinct and nonzero ids.
   *
   * @return The recovered key, or the failure.
   */
  static BlsResult<Bls24PublicKey> recover_shares(std::span<const Bls24PkShare> shares);

  /**
   * Encrypts one plaintext per recipient under one fresh ephemeral key, with
   * AES-256-GCM keyed by HKDF-SHA256. The process aborts when the system's
   * random source fails. The header defining the envelope completes the result.
   *
   * @param[in] recipients The recipients' keys.
   * @param[in] plaintexts One plaintext per recipient.
   * @param[in] aad        The associated data authenticated alongside.
   *
   * @return The envelope, or the failure.
   */
  static BlsResult<Bls24EsMultiEnvelope> encrypt_multi_es_aes256gcm_hkdfsha256(
    std::span<const Bls24PublicKey> recipients,
    std::span<const std::span<const uint8_t>> plaintexts,
    std::span<const uint8_t> aad
  );

  /**
   * Copies the encoding.
   *
   * @return The compressed point.
   */
  [[nodiscard]] std::array<uint8_t, kBls24PkLen> to_bytes() const;

  /**
   * Verifies a signature over a digest.
   *
   * @param[in] digest The digest.
   * @param[in] sig    The signature.
   *
   * @return Nothing when the signature verifies, or BlsError::VerifyFailed.
   */
  BlsResult<void> verify_digest(
    const std::array<uint8_t, kBls24DigestLen>& digest, const Bls24Signature& sig
  ) const;

  /**
   * Verifies a signature over a message.
   *
   * @param[in] msg The message.
   * @param[in] sig The signature.
   *
   * @return Nothing when the signature verifies, or BlsError::VerifyFailed.
   */
  BlsResult<void> verify_message(std::span<const uint8_t> msg, const Bls24Signature& sig) const;

  /**
   * Verifies a proof of possession of the secret key behind this key.
   *
   * @param[in] pop The proof.
   *
   * @return Nothing when the proof verifies, or BlsError::VerifyFailed.
   */
  BlsResult<void> verify_possession(const Bls24Signature& pop) const;

  /**
   * Adds the generator times a tweak to this key.
   *
   * @param[in] tweak The tweak.
   *
   * @return The sum, or the failure.
   */
  BlsResult<Bls24PublicKey> add_tweak(const std::array<uint8_t, kBls24SkLen>& tweak) const;

  /**
   * Multiplies this key by a tweak.
   *
   * @param[in] tweak The nonzero tweak.
   *
   * @return The product, or the failure.
   */
  BlsResult<Bls24PublicKey> mul_tweak(const std::array<uint8_t, kBls24SkLen>& tweak) const;

  /**
   * Negates this key.
   *
   * @return The negation, or the failure.
   */
  BlsResult<Bls24PublicKey> negate() const;

  /**
   * Encrypts a plaintext to this key under a fresh ephemeral key, with
   * AES-256-GCM keyed by HKDF-SHA256. The process aborts when the system's
   * random source fails. The header defining the envelope completes the result.
   *
   * @param[in] plaintext The plaintext.
   * @param[in] aad       The associated data authenticated alongside.
   *
   * @return The envelope, which decrypts at recipient index 0, or the
   *         failure.
   */
  BlsResult<Bls24EsEnvelope> encrypt_es_aes256gcm_hkdfsha256(
    std::span<const uint8_t> plaintext, std::span<const uint8_t> aad
  ) const;
};

/** A participant's share of a public key. */
class Bls24PkShare : public _details::BlsShare<Bls24PublicKey>
{
public:
  using BlsShare::BlsShare;

public:
  /** @return A borrow of the public key share. */
  [[nodiscard]] const Bls24PublicKey& public_key() const DASHPAY_LIFETIMEBOUND { return m_value; }
};
} // namespace dashpay::pkc
