//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#include <dashpay/pow.h>

#include <stddef.h>

/**
 * Calls each function of the C interface, inside and outside its contract.
 *
 * @return Zero when every call reports the status its contract promises.
 */
int main(void)
{
  static const char message[] = "abc";
  dashpow_context cc;
  unsigned char digest[DASHPOW_SIZE];

  if (dashpow_open(NULL) != DASHPOW_ERR_FFI_INVALID_INPUT) {
    return 1;
  }
  if (dashpow_open(&cc) != DASHPOW_OK) {
    return 2;
  }
  if (dashpow(&cc, message, sizeof(message) - 1) != DASHPOW_OK) {
    return 3;
  }
  if (dashpow(&cc, NULL, 1) != DASHPOW_ERR_FFI_INVALID_INPUT) {
    return 4;
  }
  if (dashpow_close(&cc, NULL) != DASHPOW_ERR_FFI_INVALID_INPUT) {
    return 5;
  }
  if (dashpow_close(&cc, digest) != DASHPOW_OK) {
    return 6;
  }
  return 0;
}
