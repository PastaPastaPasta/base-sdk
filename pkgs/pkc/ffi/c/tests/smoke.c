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
 * Derives a BLS12-381 secret key through the C interface, inside and outside
 * its contract.
 *
 * @return Zero when every call reports the status its contract promises.
 */
static int smoke_bls12(void)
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

/**
 * Derives a BLS24-509 secret key through the C interface, inside and outside
 * its contract.
 *
 * @return Zero when every call reports the status its contract promises.
 */
static int smoke_bls24(void)
{
  uint8_t ikm[32];
  dashpkc_bls24_sk sk;

  memset(ikm, 7, sizeof(ikm));
  if (dashpkc_bls24_sk_from_ikm(NULL, sizeof(ikm), &sk) != DASHPKC_ERR_FFI_INVALID_INPUT) {
    return 4;
  }
  if (dashpkc_bls24_sk_from_ikm(ikm, sizeof(ikm), NULL) != DASHPKC_ERR_FFI_INVALID_INPUT) {
    return 5;
  }
  if (dashpkc_bls24_sk_from_ikm(ikm, sizeof(ikm), &sk) != DASHPKC_OK) {
    return 6;
  }
  dashpkc_bls24_sk_zeroize(&sk);
  return 0;
}

/**
 * Runs the smoke test of each curve.
 *
 * @return Zero when every curve passes, or the first failure's code.
 */
int main(void)
{
  const int bls12 = smoke_bls12();
  const int bls24 = smoke_bls24();
  return bls12 != 0 ? bls12 : bls24;
}
