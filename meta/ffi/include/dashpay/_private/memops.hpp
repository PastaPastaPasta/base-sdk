//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

#include <dashpay/_private/allocators.h>

#include <cstddef>
#include <cstdint>
#include <vector>

namespace dashpay::_private {
/** Byte strings laid end to end, as the C interface takes a list of them. */
struct FfiByteStrings {
  //! Every string's bytes, laid end to end.
  FfiVector<uint8_t> bytes{};

  //! The length of each string.
  std::vector<size_t> lens{};
};

/**
 * Lays byte strings end to end.
 *
 * @param[in] strings The byte strings, each a sized range of bytes.
 *
 * @return The bytes and the length of each string.
 */
template <typename R>
FfiByteStrings ffi_byte_strings(const R& strings)
{
  FfiByteStrings flat;
  for (const auto& string : strings) {
    flat.lens.push_back(string.size());
    flat.bytes.insert(flat.bytes.end(), string.begin(), string.end());
  }
  return flat;
}
} // namespace dashpay::_private
