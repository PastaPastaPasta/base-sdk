//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#include <dashpay/pkc.h>

#include <array>
#include <cstdint>

namespace {
/**
 * Derives a BLS12-381 secret key through the C interface, inside and outside
 * its contract.
 *
 * @return Zero when every call reports the status its contract promises.
 */
int smoke_bls12()
{
  std::array<uint8_t, 32> seed{};
  dashpkc_bls12_sk sk{};

  seed.fill(7);
  if (dashpkc_bls12_sk_from_seed(DASHPKC_BLS_SCHEME_BASIC, nullptr, seed.size(), &sk) !=
      DASHPKC_ERR_FFI_INVALID_INPUT) {
    return 1;
  }
  if (dashpkc_bls12_sk_from_seed(DASHPKC_BLS_SCHEME_BASIC, seed.data(), seed.size(), nullptr) !=
      DASHPKC_ERR_FFI_INVALID_INPUT) {
    return 2;
  }
  if (dashpkc_bls12_sk_from_seed(DASHPKC_BLS_SCHEME_BASIC, seed.data(), seed.size(), &sk) !=
      DASHPKC_OK) {
    return 3;
  }
  return 0;
}

/**
 * Derives a BLS24-509 secret key through the C interface, inside and outside
 * its contract.
 *
 * @return Zero when every call reports the status its contract promises.
 */
int smoke_bls24()
{
  std::array<uint8_t, 32> ikm{};
  dashpkc_bls24_sk sk{};

  ikm.fill(7);
  if (dashpkc_bls24_sk_from_ikm(nullptr, ikm.size(), &sk) != DASHPKC_ERR_FFI_INVALID_INPUT) {
    return 4;
  }
  if (dashpkc_bls24_sk_from_ikm(ikm.data(), ikm.size(), nullptr) != DASHPKC_ERR_FFI_INVALID_INPUT) {
    return 5;
  }
  if (dashpkc_bls24_sk_from_ikm(ikm.data(), ikm.size(), &sk) != DASHPKC_OK) {
    return 6;
  }
  dashpkc_bls24_sk_zeroize(&sk);
  return 0;
}
} // namespace

/**
 * Runs the smoke test of each curve.
 *
 * @return Zero when every curve passes, or the first failure's code.
 */
int main()
{
  const int bls12 = smoke_bls12();
  const int bls24 = smoke_bls24();
  return bls12 != 0 ? bls12 : bls24;
}
