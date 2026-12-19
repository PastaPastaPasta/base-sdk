//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

#include <dashpay/pkc/bls/error.hpp>
#include <dashpay/pkc/bls/share_id.hpp>

#include <algorithm>
#include <iterator>
#include <ranges>
#include <span>
#include <vector>

namespace dashpay::pkc {
/**
 * Interpolates shares back to the constant term.
 *
 * @param[in] fn     The function of the C interface that interpolates.
 * @param[in] shares The shares.
 * @param[in] value  Borrows the value of a share.
 *
 * @return The recovered value, or the failure.
 */
template <typename F, typename S, typename T>
BlsResult<T> bls_recover(F fn, std::span<const S> shares, const T& (S::*value)() const)
{
  std::vector<BlsShareId> ids;
  std::ranges::transform(shares, std::back_inserter(ids), &S::id);
  return _details::BlsFfi::raws(shares | std::views::transform(value))
    .and_then([&](const auto& values) {
      return _details::BlsFfi::call<T>(fn, values.data(), std::span<const BlsShareId>{ids});
    });
}
} // namespace dashpay::pkc
