//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

// Helpers for the programs that link the release's own sources.

#pragma once

#include "common.hpp"

#include <bls/bls.h>

namespace corpus {

/**
 * Sets the layout the release's wrapper writes, through its flag.
 *
 * @param[in] legacy  Whether to write the legacy layout.
 */
inline void UseLegacy(bool legacy)
{
  bls::bls_legacy_scheme.store(legacy);
}

/**
 * Reads a wrapper object from bytes, through the release's setter.
 *
 * @param[in] bytes   Serialized object.
 * @param[in] legacy  Whether to read the legacy layout.
 *
 * @return The object read from @p bytes.
 */
template <typename T>
T FromBytes(const Bytes& bytes, bool legacy)
{
  T obj;
  if constexpr (requires { obj.SetBytes(Span<const uint8_t>(bytes), legacy); }) {
    obj.SetBytes(Span<const uint8_t>(bytes), legacy);
  } else {
    obj.SetByteVector(Span<const uint8_t>(bytes), legacy);
  }
  if (!obj.IsValid()) {
    throw std::invalid_argument("bytes the release does not read");
  }
  return obj;
}

template <typename T>
std::string WrapperHex(const T& obj, bool legacy)
{
  return Hex(obj.ToByteVector(legacy));
}

} // namespace corpus
