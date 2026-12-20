//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#include "tests/util/fixtures.h"

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <utility>
#include <vector>

using dashpay::pkc::Bls24EsEnvelope;
using dashpay::pkc::Bls24EsMultiEnvelope;
using dashpay::pkc::BlsPlaintext;
using dashpay::pkc::kBls24MaxEnvelopeLen;
using dashpay::pkc::kBls24MaxMultiRecipients;
using dashpay::pkc::kBls24TagLen;

namespace {
const std::array<uint8_t, 3> kAad{'a', 'a', 'd'};

/**
 * Compares two runs of bytes.
 *
 * @param[in] a One run.
 * @param[in] b Another run.
 *
 * @return True when the runs hold equal bytes.
 */
bool equal(std::span<const uint8_t> a, std::span<const uint8_t> b)
{
  return std::ranges::equal(a, b);
}
} // namespace

BOOST_AUTO_TEST_SUITE(bls24_encrypt_tests)

BOOST_AUTO_TEST_CASE(dh_exchange_agrees_from_either_side)
{
  auto ab = key_of(2).dh_exchange(key_of(3).public_key().value());
  const auto ba = key_of(3).dh_exchange(key_of(2).public_key().value());
  BOOST_REQUIRE(ab.has_value() && ba.has_value());
  BOOST_CHECK(ab->as_bytes().size() == dashpay::pkc::kBls24SharedLen);
  BOOST_CHECK(equal(ab->as_bytes(), ba->as_bytes()));

  const dashpay::pkc::Bls24Shared taken{std::move(*ab)};
  BOOST_CHECK(equal(taken.as_bytes(), ba->as_bytes()));
  // NOLINTNEXTLINE(bugprone-use-after-move,clang-analyzer-cplusplus.Move)
  BOOST_CHECK(ab->as_bytes().empty());
}

BOOST_AUTO_TEST_CASE(secret_key_that_was_moved_from_fails_to_exchange_and_open)
{
  const Bls24SecretKey sk{moved_from_key()};
  const Bls24PublicKey pk{key_of(2).public_key().value()};
  const std::vector<uint8_t> msg{1, 2, 3};
  const Bls24EsEnvelope sealed{pk.encrypt_es_aes256gcm_hkdfsha256(msg, kAad).value()};
  const Bls24EsMultiEnvelope many{Bls24PublicKey::encrypt_multi_es_aes256gcm_hkdfsha256(
                                    std::array{pk}, std::array{std::span<const uint8_t>{msg}}, kAad
  )
                                    .value()};

  BOOST_CHECK(fails(sk.dh_exchange(pk), BlsError::FfiInvalidInput));
  BOOST_CHECK(fails(sk.decrypt_es_aes256gcm_hkdfsha256(sealed, 0, kAad), BlsError::FfiInvalidInput)
  );
  BOOST_CHECK(
    fails(sk.decrypt_multi_es_aes256gcm_hkdfsha256(many, 0, kAad), BlsError::FfiInvalidInput)
  );
}

BOOST_AUTO_TEST_CASE(an_envelope_opens_for_its_recipient_alone)
{
  const Bls24SecretKey alice{key_of(1)};
  const Bls24SecretKey bob{key_of(2)};
  const std::vector<uint8_t> msg{1, 2, 3, 4, 5};

  const Bls24EsEnvelope sealed =
    bob.public_key().value().encrypt_es_aes256gcm_hkdfsha256(msg, kAad).value();
  BOOST_CHECK(sealed.ciphertext().size() == msg.size() + kBls24TagLen);
  const auto opened = bob.decrypt_es_aes256gcm_hkdfsha256(sealed, 0, kAad);
  BOOST_REQUIRE(opened.has_value());
  BOOST_CHECK(equal(*opened, msg));

  const auto decrypt_failed = [](const BlsResult<BlsPlaintext>& result) {
    return !result && result.error() == BlsError::DecryptFailed;
  };
  BOOST_CHECK(decrypt_failed(alice.decrypt_es_aes256gcm_hkdfsha256(sealed, 0, kAad)));
  BOOST_CHECK(decrypt_failed(bob.decrypt_es_aes256gcm_hkdfsha256(sealed, 1, kAad)));
  BOOST_CHECK(decrypt_failed(bob.decrypt_es_aes256gcm_hkdfsha256(sealed, 0, {})));

  const auto parsed = Bls24EsEnvelope::make(sealed.ephemeral_pk(), sealed.ciphertext());
  BOOST_REQUIRE(parsed.has_value());
  BOOST_CHECK(bob.decrypt_es_aes256gcm_hkdfsha256(*parsed, 0, kAad).has_value());
  BOOST_CHECK(fails(
    Bls24EsEnvelope::make(sealed.ephemeral_pk(), {1, 2, 3}), BlsError::InvalidCiphertextLength
  ));
}

BOOST_AUTO_TEST_CASE(a_multi_envelope_opens_each_recipient_at_its_index)
{
  const std::vector<Bls24SecretKey> sks{keys_of({1, 2})};
  const std::vector<Bls24PublicKey> pks{sks[0].public_key().value(), sks[1].public_key().value()};
  const std::vector<uint8_t> first{1, 2};
  const std::vector<uint8_t> second{3, 4, 5};
  const std::vector<std::span<const uint8_t>> plaintexts{first, second};

  const Bls24EsMultiEnvelope sealed =
    Bls24PublicKey::encrypt_multi_es_aes256gcm_hkdfsha256(pks, plaintexts, kAad).value();
  BOOST_REQUIRE(sealed.ciphertexts().size() == 2);
  BOOST_CHECK(equal(sks[0].decrypt_multi_es_aes256gcm_hkdfsha256(sealed, 0, kAad).value(), first));
  BOOST_CHECK(equal(sks[1].decrypt_multi_es_aes256gcm_hkdfsha256(sealed, 1, kAad).value(), second));
  BOOST_CHECK(
    fails(sks[0].decrypt_multi_es_aes256gcm_hkdfsha256(sealed, 1, kAad), BlsError::DecryptFailed)
  );
  BOOST_CHECK(
    fails(sks[0].decrypt_multi_es_aes256gcm_hkdfsha256(sealed, 2, kAad), BlsError::IndexOutOfRange)
  );

  // A ciphertext lifted out decrypts at the index it was sealed for.
  const Bls24EsEnvelope lifted{sealed.to_envelope(1).value()};
  BOOST_CHECK(equal(sks[1].decrypt_es_aes256gcm_hkdfsha256(lifted, 1, kAad).value(), second));
  BOOST_CHECK(!sealed.to_envelope(2).has_value());

  const auto parsed = Bls24EsMultiEnvelope::make(sealed.ephemeral_pk(), sealed.ciphertexts());
  BOOST_REQUIRE(parsed.has_value());
  BOOST_CHECK(sks[1].decrypt_multi_es_aes256gcm_hkdfsha256(*parsed, 1, kAad).has_value());
  BOOST_CHECK(fails(
    Bls24PublicKey::encrypt_multi_es_aes256gcm_hkdfsha256(
      pks, std::span{plaintexts}.first(1), kAad
    ),
    BlsError::CountMismatch
  ));
}

BOOST_AUTO_TEST_CASE(envelopes_past_their_bounds_fail_before_they_are_copied)
{
  const Bls24PublicKey pk{key_of(1).public_key().value()};
  const std::vector<Bls24PublicKey> crowd(kBls24MaxMultiRecipients + 1, pk);
  const std::vector<std::span<const uint8_t>> empties(crowd.size());
  BOOST_CHECK(fails(
    Bls24PublicKey::encrypt_multi_es_aes256gcm_hkdfsha256(crowd, empties, kAad),
    BlsError::IndexTooLarge
  ));
  BOOST_CHECK(fails(
    Bls24EsMultiEnvelope::make(pk, std::vector<std::vector<uint8_t>>(crowd.size())),
    BlsError::IndexTooLarge
  ));

  const std::vector<uint8_t> wide(kBls24MaxEnvelopeLen);
  BOOST_CHECK(fails(pk.encrypt_es_aes256gcm_hkdfsha256(wide, kAad), BlsError::EnvelopeTooLarge));

  // The bound counts the ephemeral key, the length prefix and the tag.
  const size_t fits{kBls24MaxEnvelopeLen - kBls24PkLen - 5 - kBls24TagLen};
  BOOST_CHECK(pk.encrypt_es_aes256gcm_hkdfsha256(std::span{wide}.first(fits), kAad).has_value());
  BOOST_CHECK(fails(
    pk.encrypt_es_aes256gcm_hkdfsha256(std::span{wide}.first(fits + 1), kAad),
    BlsError::EnvelopeTooLarge
  ));
  BOOST_CHECK(fails(
    Bls24EsMultiEnvelope::make(pk, {std::vector<uint8_t>(kBls24MaxEnvelopeLen + 1)}),
    BlsError::EnvelopeTooLarge
  ));
  const std::vector<std::span<const uint8_t>> halves(2, std::span{wide}.first(wide.size() / 2));
  BOOST_CHECK(fails(
    Bls24PublicKey::encrypt_multi_es_aes256gcm_hkdfsha256(std::span{crowd}.first(2), halves, kAad),
    BlsError::EnvelopeTooLarge
  ));
}

BOOST_AUTO_TEST_CASE(an_envelope_that_was_moved_from_fails_to_open)
{
  const Bls24SecretKey bob{key_of(2)};
  const std::vector<uint8_t> msg{1, 2, 3};
  Bls24EsEnvelope sealed{bob.public_key().value().encrypt_es_aes256gcm_hkdfsha256(msg, kAad).value(
  )};
  const Bls24EsEnvelope moved{std::move(sealed)};
  // NOLINTBEGIN(bugprone-use-after-move,clang-analyzer-cplusplus.Move)
  BOOST_CHECK(
    fails(bob.decrypt_es_aes256gcm_hkdfsha256(sealed, 0, kAad), BlsError::InvalidCiphertextLength)
  );
  // NOLINTEND(bugprone-use-after-move,clang-analyzer-cplusplus.Move)
  BOOST_CHECK(equal(bob.decrypt_es_aes256gcm_hkdfsha256(moved, 0, kAad).value(), msg));
}

BOOST_AUTO_TEST_SUITE_END()
