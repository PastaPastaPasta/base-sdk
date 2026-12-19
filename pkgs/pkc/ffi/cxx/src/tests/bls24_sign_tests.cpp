//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#include "tests/util/fixtures.h"

#include <boost/test/unit_test.hpp>

#include <array>
#include <cstdint>

BOOST_AUTO_TEST_SUITE(bls24_sign_tests)

BOOST_AUTO_TEST_CASE(signatures_verify_and_round_trip_through_their_encoding)
{
  const Bls24SecretKey sk{key_of(1)};
  const Bls24PublicKey pk{sk.public_key().value()};
  const std::array<uint8_t, 3> msg{'a', 'b', 'c'};

  const Bls24Signature by_digest{sk.sign_digest(digest_of(1)).value()};
  const Bls24Signature by_message{sk.sign_message(msg).value()};
  const Bls24Signature pop{sk.prove_possession().value()};

  BOOST_CHECK(pk.verify_digest(digest_of(1), by_digest).has_value());
  BOOST_CHECK(pk.verify_message(msg, by_message).has_value());
  BOOST_CHECK(pk.verify_possession(pop).has_value());

  // A message of no bytes crosses as no pointer.
  BOOST_CHECK(pk.verify_message({}, sk.sign_message({}).value()).has_value());

  BOOST_CHECK(Bls24Signature::from_bytes(by_digest.to_bytes()).value() == by_digest);
  BOOST_CHECK(by_digest != by_message);
  BOOST_CHECK((by_digest <=> pop) == (by_digest.to_bytes() <=> pop.to_bytes()));
}

BOOST_AUTO_TEST_CASE(verification_refuses_another_message_or_key)
{
  const Bls24SecretKey sk{key_of(1)};
  const Bls24PublicKey pk{sk.public_key().value()};
  const Bls24Signature sig{sk.sign_digest(digest_of(1)).value()};

  BOOST_CHECK(fails(pk.verify_digest(digest_of(2), sig), BlsError::VerifyFailed));
  BOOST_CHECK(
    fails(key_of(2).public_key().value().verify_digest(digest_of(1), sig), BlsError::VerifyFailed)
  );
  BOOST_CHECK(fails(pk.verify_message({}, sig), BlsError::VerifyFailed));
  BOOST_CHECK(fails(pk.verify_possession(sig), BlsError::VerifyFailed));
}

BOOST_AUTO_TEST_CASE(secret_key_that_was_moved_from_fails_to_sign)
{
  const Bls24SecretKey sk{moved_from_key()};

  BOOST_CHECK(fails(sk.sign_digest(digest_of(1)), BlsError::FfiInvalidInput));
  BOOST_CHECK(fails(sk.sign_message({}), BlsError::FfiInvalidInput));
  BOOST_CHECK(fails(sk.prove_possession(), BlsError::FfiInvalidInput));
}

BOOST_AUTO_TEST_SUITE_END()
