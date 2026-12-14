//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#include <dashpay/pkc.h>

#include <array>
#include <cstdint>

/**
 * Derives a secret key through the C interface, inside and outside its
 * contract.
 *
 * @return Zero when every call reports the status its contract promises.
 */
int main()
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
