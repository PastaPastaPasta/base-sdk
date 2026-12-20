//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#include "tests/util/fixtures.h"

#include <boost/test/unit_test.hpp>
#include <dashpay/_private/allocators.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <new>
#include <type_traits>
#include <utility>

BOOST_AUTO_TEST_SUITE(bls24_keys_tests)

BOOST_AUTO_TEST_CASE(keys_round_trip_through_their_encodings)
{
  const Bls24SecretKey sk{key_of(7)};
  const Bls24PublicKey pk{sk.public_key().value()};

  const auto parsed = Bls24SecretKey::from_bytes(sk.as_bytes().first<kBls24SkLen>());
  BOOST_REQUIRE(parsed.has_value());
  BOOST_CHECK(std::ranges::equal(parsed->as_bytes(), sk.as_bytes()));
  BOOST_CHECK(Bls24PublicKey::from_bytes(pk.to_bytes()).value() == pk);

  BOOST_CHECK(sk.verify_pubkey(pk));
  BOOST_CHECK(!key_of(2).verify_pubkey(pk));
}

BOOST_AUTO_TEST_CASE(keys_order_as_their_encodings_order)
{
  const Bls24PublicKey a{key_of(1).public_key().value()};
  const Bls24PublicKey b{key_of(2).public_key().value()};

  BOOST_CHECK(a == a);
  BOOST_CHECK(a != b);
  BOOST_CHECK((a <=> b) == (a.to_bytes() <=> b.to_bytes()));
  BOOST_CHECK((b <=> a) == (b.to_bytes() <=> a.to_bytes()));

  BOOST_CHECK(share_id(1) == share_id(1));
  BOOST_CHECK(share_id(1) < share_id(2));
  BOOST_CHECK(share_id(2).as_bytes().size() == kBlsIdLen);
  BOOST_CHECK(share_id(2).as_bytes().back() == 2);
}

BOOST_AUTO_TEST_CASE(key_material_derives_one_key_and_fresh_keys_differ)
{
  const std::array<uint8_t, 32> ikm{};
  const auto sk = Bls24SecretKey::from_ikm(ikm);
  BOOST_REQUIRE(sk.has_value());
  BOOST_CHECK(std::ranges::equal(sk->as_bytes(), Bls24SecretKey::from_ikm(ikm).value().as_bytes()));

  BOOST_CHECK(!std::ranges::equal(
    Bls24SecretKey::generate().value().as_bytes(), Bls24SecretKey::generate().value().as_bytes()
  ));
}

BOOST_AUTO_TEST_CASE(a_refused_encoding_names_its_failure)
{
  const std::array<uint8_t, 31> weak{};
  BOOST_CHECK(fails(Bls24SecretKey::from_ikm(weak), BlsError::InvalidKeyMaterial));
  BOOST_CHECK(fails(Bls24SecretKey::from_ikm({}), BlsError::InvalidKeyMaterial));

  std::array<uint8_t, kBls24SkLen> scalar{};
  BOOST_CHECK(fails(Bls24SecretKey::from_bytes(scalar), BlsError::InvalidSecretKey));
  scalar.fill(0xff);
  BOOST_CHECK(fails(Bls24SecretKey::from_bytes(scalar), BlsError::InvalidSecretKey));

  const std::array<uint8_t, kBls24PkLen> pk{};
  BOOST_CHECK(fails(Bls24PublicKey::from_bytes(pk), BlsError::InvalidPublicKey));
  const std::array<uint8_t, kBls24SigLen> sig{};
  BOOST_CHECK(fails(Bls24Signature::from_bytes(sig), BlsError::InvalidSignature));
}

BOOST_AUTO_TEST_CASE(secret_key_moves_and_clones_into_memory_of_its_own)
{
  static_assert(!std::is_copy_constructible_v<Bls24SecretKey>);
  static_assert(!std::is_copy_assignable_v<Bls24SecretKey>);
  static_assert(std::is_nothrow_move_constructible_v<Bls24SecretKey>);

  Bls24SecretKey sk{key_of(7)};
  const uint8_t* const held{sk.as_bytes().data()};

  const Bls24SecretKey copy{sk.clone().value()};
  BOOST_CHECK(std::ranges::equal(copy.as_bytes(), sk.as_bytes()));
  BOOST_CHECK(copy.as_bytes().data() != held);

  const Bls24SecretKey moved{std::move(sk)};
  BOOST_CHECK(moved.as_bytes().data() == held);
  BOOST_CHECK(std::ranges::equal(moved.as_bytes(), copy.as_bytes()));
}

BOOST_AUTO_TEST_CASE(secret_key_that_was_moved_from_fails_every_operation)
{
  const Bls24SecretKey sk{moved_from_key()};

  BOOST_CHECK(sk.as_bytes().empty());
  BOOST_CHECK(fails(sk.clone(), BlsError::FfiInvalidInput));
  BOOST_CHECK(fails(sk.public_key(), BlsError::FfiInvalidInput));
  BOOST_CHECK(!sk.verify_pubkey(key_of(1).public_key().value()));
}

BOOST_AUTO_TEST_CASE(allocator_refuses_a_count_whose_bytes_overflow)
{
  dashpay::_private::FfiAllocator<uint64_t> allocator;
  BOOST_CHECK_THROW(
    static_cast<void>(allocator.allocate(std::numeric_limits<size_t>::max())),
    std::bad_array_new_length
  );
}

BOOST_AUTO_TEST_SUITE_END()
