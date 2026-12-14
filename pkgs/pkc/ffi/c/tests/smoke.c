//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#include <dashpay/pkc.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/**
 * Derives a secret key through the C interface, inside and outside its
 * contract.
 *
 * @return Zero when every call reports the status its contract promises.
 */
int main(void)
{
  uint8_t seed[32];
  dashpkc_bls12_sk sk;

  memset(seed, 7, sizeof(seed));
  if (dashpkc_bls12_sk_from_seed(DASHPKC_BLS_SCHEME_BASIC, NULL, sizeof(seed), &sk) !=
      DASHPKC_ERR_FFI_INVALID_INPUT) {
    return 1;
  }
  if (dashpkc_bls12_sk_from_seed(DASHPKC_BLS_SCHEME_BASIC, seed, sizeof(seed), NULL) !=
      DASHPKC_ERR_FFI_INVALID_INPUT) {
    return 2;
  }
  if (dashpkc_bls12_sk_from_seed(DASHPKC_BLS_SCHEME_BASIC, seed, sizeof(seed), &sk) != DASHPKC_OK) {
    return 3;
  }
  return 0;
}
