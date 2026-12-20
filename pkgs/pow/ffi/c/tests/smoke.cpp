//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#include <dashpay/pow.h>

#include <array>
#include <string_view>

/**
 * Calls each function of the C interface, inside and outside its contract.
 *
 * @return Zero when every call reports the status its contract promises.
 */
int main()
{
  constexpr std::string_view message = "abc";
  dashpow_context cc{};
  std::array<unsigned char, DASHPOW_SIZE> digest{};

  if (dashpow_open(nullptr) != DASHPOW_ERR_FFI_INVALID_INPUT) {
    return 1;
  }
  if (dashpow_open(&cc) != DASHPOW_OK) {
    return 2;
  }
  if (dashpow(&cc, message.data(), message.size()) != DASHPOW_OK) {
    return 3;
  }
  if (dashpow(&cc, nullptr, 1) != DASHPOW_ERR_FFI_INVALID_INPUT) {
    return 4;
  }
  if (dashpow_close(&cc, nullptr) != DASHPOW_ERR_FFI_INVALID_INPUT) {
    return 5;
  }
  if (dashpow_close(&cc, digest.data()) != DASHPOW_OK) {
    return 6;
  }
  return 0;
}
