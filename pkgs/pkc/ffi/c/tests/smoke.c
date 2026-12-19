//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#include <dashpay/_private/allocators.h>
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
 * Allocates and releases through the library, inside and outside its contract.
 *
 * @return Zero when the memory is zeroed and each refusal is NULL.
 */
static int smoke_allocator(void)
{
  uint8_t* const bytes = dashpay_alloc(16, 8);
  size_t i;

  if (bytes == NULL) {
    return 8;
  }
  for (i = 0; i < 16; ++i) {
    if (bytes[i] != 0) {
      return 9;
    }
  }
  dashpay_free(bytes, 16, 8);
  dashpay_free(NULL, 16, 8);
  if (dashpay_alloc(0, 1) != NULL || dashpay_alloc(16, 3) != NULL) {
    return 10;
  }
  return 0;
}

/**
 * Runs the smoke test of each curve and of the allocator.
 *
 * @return Zero when every test passes, or the first failure's code.
 */
int main(void)
{
  const int bls12 = smoke_bls12();
  const int bls24 = smoke_bls24();
  const int allocator = smoke_allocator();
  if (bls12 != 0) {
    return bls12;
  }
  return bls24 != 0 ? bls24 : allocator;
}
