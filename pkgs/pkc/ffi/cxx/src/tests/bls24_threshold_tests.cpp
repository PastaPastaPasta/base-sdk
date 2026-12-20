//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#include "tests/util/fixtures.h"

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

using dashpay::pkc::Bls24PkShare;
using dashpay::pkc::Bls24SigShare;
using dashpay::pkc::Bls24SkShare;

BOOST_AUTO_TEST_SUITE(bls24_threshold_tests)

BOOST_AUTO_TEST_CASE(shares_of_a_key_recover_what_the_key_makes)
{
  const Bls24SecretKey sk{key_of(7)};
  const std::vector<BlsShareId> ids{share_id(1), share_id(2), share_id(3), share_id(4)};
  const std::array<uint8_t, 3> msg{'a', 'b', 'c'};
  std::vector<Bls24SkShare> shares{sk.split(3, ids).value()};

  std::vector<Bls24PkShare> pk_shares;
  std::vector<Bls24SigShare> by_digest;
  std::vector<Bls24SigShare> by_message;
  for (const Bls24SkShare& share : shares) {
    pk_shares.emplace_back(share.id(), share.secret_key().public_key().value());
    by_digest.push_back(share.sign_digest(digest_of(9)).value());
    by_message.push_back(share.sign_message(msg).value());
    BOOST_CHECK(by_digest.back().id() == share.id());
    BOOST_CHECK(
      pk_shares.back().public_key().verify_message(msg, by_message.back().signature()).has_value()
    );
  }

  // The last three shares recover what the first three recover.
  BOOST_CHECK(
    Bls24PublicKey::recover_shares(std::span{pk_shares}.last(3)).value() == sk.public_key().value()
  );
  BOOST_CHECK(
    Bls24Signature::recover_shares(std::span{by_digest}.last(3)).value() ==
    sk.sign_digest(digest_of(9)).value()
  );
  BOOST_CHECK(
    Bls24Signature::recover_shares(std::span{by_message}.first(3)).value() ==
    sk.sign_message(msg).value()
  );
  BOOST_CHECK(fails(
    Bls24PublicKey::recover_shares(std::span{pk_shares}.first(1)), BlsError::InsufficientShares
  ));
  BOOST_CHECK(fails(
    Bls24Signature::recover_shares(std::span{by_digest}.first(1)), BlsError::InsufficientShares
  ));

  // A share that was moved from holds no key, alone or in a list.
  const Bls24SkShare taken{std::move(shares[1])};
  BOOST_CHECK(taken.id() == ids[1]);
  BOOST_CHECK(fails(shares[1].sign_digest(digest_of(9)), BlsError::FfiInvalidInput));
  BOOST_CHECK(fails(
    Bls24SecretKey::recover_shares(std::span<const Bls24SkShare>{shares}.first(3)),
    BlsError::FfiInvalidInput
  ));
}

BOOST_AUTO_TEST_CASE(any_quorum_recovers_a_split_key)
{
  const Bls24SecretKey sk{key_of(7)};
  const std::vector<BlsShareId> ids{
    share_id(1), share_id(2), share_id(3), share_id(4), share_id(5)
  };
  const std::vector<Bls24SkShare> shares{sk.split(3, ids).value()};
  BOOST_REQUIRE(shares.size() == ids.size());

  for (size_t start = 0; start + 3 <= shares.size(); ++start) {
    const std::span<const Bls24SkShare> quorum{shares.data() + start, 3};
    BOOST_CHECK(
      Bls24SecretKey::recover_shares(quorum).value().public_key().value() == sk.public_key().value()
    );
  }
  BOOST_CHECK(
    Bls24SecretKey::recover_shares(std::span<const Bls24SkShare>{shares.data(), 2})
      .value()
      .public_key()
      .value() != sk.public_key().value()
  );
  BOOST_CHECK(fails(sk.split(6, ids), BlsError::InvalidThreshold));
  BOOST_CHECK(fails(sk.split(1, ids), BlsError::InvalidThreshold));
  BOOST_CHECK(fails(sk.split(2, std::array{share_id(1), share_id(1)}), BlsError::DuplicateShareId));
  BOOST_CHECK(fails(sk.split(2, std::array{share_id(0), share_id(1)}), BlsError::ZeroScalar));
  BOOST_CHECK(fails(
    Bls24SecretKey::recover_shares(std::span<const Bls24SkShare>{shares.data(), 1}),
    BlsError::InsufficientShares
  ));
}

BOOST_AUTO_TEST_CASE(derived_shares_agree_across_keys_and_signatures)
{
  const std::vector<Bls24SecretKey> sks{keys_of({1, 2, 3})};
  std::vector<Bls24PublicKey> pks;
  std::vector<Bls24Signature> sigs;
  for (const Bls24SecretKey& sk : sks) {
    pks.push_back(sk.public_key().value());
    sigs.push_back(sk.sign_digest(digest_of(9)).value());
  }
  // The polynomial 1 + 2x + 3x^2 is 17 at 2.
  const Bls24SecretKey share{Bls24SecretKey::derive_share(sks, share_id(2)).value()};
  BOOST_CHECK(share.public_key().value() == key_of(17).public_key().value());
  BOOST_CHECK(Bls24PublicKey::derive_share(pks, share_id(2)).value() == share.public_key().value());
  BOOST_CHECK(
    Bls24Signature::derive_share(sigs, share_id(2)).value() ==
    share.sign_digest(digest_of(9)).value()
  );
  BOOST_CHECK(fails(
    Bls24SecretKey::derive_share(std::span<const Bls24SecretKey>{sks.data(), 1}, share_id(2)),
    BlsError::InsufficientCoefficients
  ));
  BOOST_CHECK(fails(
    Bls24PublicKey::derive_share(std::span{pks}.first(1), share_id(2)),
    BlsError::InsufficientCoefficients
  ));
  BOOST_CHECK(fails(Bls24Signature::derive_share(sigs, share_id(0)), BlsError::ZeroScalar));
  BOOST_CHECK(fails(
    moved_from_key().split(2, std::array{share_id(1), share_id(2)}), BlsError::FfiInvalidInput
  ));
}

BOOST_AUTO_TEST_SUITE_END()
