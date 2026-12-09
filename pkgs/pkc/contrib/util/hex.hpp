//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

// Hex helpers shared by the corpus programs.

#pragma once

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace corpus {

using Bytes = std::vector<uint8_t>;

inline std::string Hex(const uint8_t* data, size_t len)
{
  static constexpr std::string_view digits = "0123456789abcdef";
  std::string out;
  out.reserve(len * 2);
  for (size_t i = 0; i < len; ++i) {
    out.push_back(digits.at(data[i] >> 4));
    out.push_back(digits.at(data[i] & 15));
  }
  return out;
}

template <typename T>
std::string Hex(const T& bytes)
{
  return Hex(reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size());
}

inline Bytes Unhex(std::string_view text)
{
  auto nibble = [](char c) -> uint8_t {
    if (c >= '0' && c <= '9') {
      return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
      return c - 'a' + 10;
    }
    throw std::invalid_argument("not lowercase hex");
  };
  if (text.size() % 2 != 0) {
    throw std::invalid_argument("odd hex length");
  }
  Bytes out(text.size() / 2);
  for (size_t i = 0; i < out.size(); ++i) {
    out[i] = nibble(text.at(2 * i)) << 4 | nibble(text.at(2 * i + 1));
  }
  return out;
}

} // namespace corpus
