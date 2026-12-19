//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#include "tests/util/fixtures.h"

#include <boost/test/unit_test.hpp>

BOOST_AUTO_TEST_SUITE(bls24_tweak_tests)

BOOST_AUTO_TEST_CASE(tweaks_move_the_public_key_as_they_move_the_secret_key)
{
  const Bls24SecretKey sk{key_of(7)};
  const Bls24PublicKey pk{sk.public_key().value()};
  Tweak tweak{};
  tweak.back() = 3;

  BOOST_CHECK(sk.add_tweak(tweak).value().public_key().value() == pk.add_tweak(tweak).value());
  BOOST_CHECK(sk.add_tweak(tweak).value().public_key().value() == key_of(10).public_key().value());
  BOOST_CHECK(sk.mul_tweak(tweak).value().public_key().value() == pk.mul_tweak(tweak).value());
  BOOST_CHECK(sk.mul_tweak(tweak).value().public_key().value() == key_of(21).public_key().value());
  BOOST_CHECK(sk.negate().value().public_key().value() == pk.negate().value());
  BOOST_CHECK(sk.negate().and_then(&Bls24SecretKey::negate).value().public_key().value() == pk);

  Tweak wide{};
  wide.fill(0xff);
  BOOST_CHECK(fails(sk.add_tweak(wide), BlsError::InvalidTweak));
  BOOST_CHECK(fails(pk.mul_tweak(wide), BlsError::InvalidTweak));
}

BOOST_AUTO_TEST_CASE(secret_key_that_was_moved_from_fails_to_tweak)
{
  const Bls24SecretKey sk{moved_from_key()};
  Tweak tweak{};
  tweak.back() = 3;

  BOOST_CHECK(fails(sk.add_tweak(tweak), BlsError::FfiInvalidInput));
  BOOST_CHECK(fails(sk.mul_tweak(tweak), BlsError::FfiInvalidInput));
  BOOST_CHECK(fails(sk.negate(), BlsError::FfiInvalidInput));
}

BOOST_AUTO_TEST_SUITE_END()
