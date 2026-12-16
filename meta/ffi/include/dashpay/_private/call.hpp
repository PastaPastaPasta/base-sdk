//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

#include <dashpay/_private/allocators.h>
#include <dashpay/_private/expected.hpp>

#include <span>
#include <tuple>
#include <type_traits>
#include <utility>

namespace dashpay::_private {
/**
 * Calls into a C interface for the wrappers that befriend it. `Status` is the
 * status of the interface and `Ok` its success, `Error` is the failure a
 * status converts to and `Invalid` the failure of a wrapper that was moved from.
 */
template <typename Status, Status Ok, typename Error, Error Invalid>
class Ffi
{
public:
  /**
   * Borrows the C value of a wrapper.
   *
   * @param[in] value The wrapper.
   *
   * @return The C value, or NULL for a wrapper that was moved from.
   */
  template <typename W>
  static auto* raw(W& value)
  {
    if constexpr (requires { value.m_raw.get(); }) {
      return value.m_raw.get();
    } else {
      return &value.m_raw;
    }
  }

  /**
   * Lowers an argument to the C arguments that carry it. A wrapper passes as
   * its C value, a list as its first item and its count, byte strings laid end
   * to end as their bytes, lengths and count, and fixed bytes or a scalar alone.
   *
   * @param[in] arg The argument.
   *
   * @return The C arguments, in their order.
   */
  template <typename A>
  static auto lower(const A& arg)
  {
    if constexpr (std::is_scalar_v<A>) {
      return std::tuple{arg};
    } else if constexpr (requires { arg.m_raw; }) {
      return std::tuple{raw(arg)};
    } else if constexpr (requires { arg.lens; }) {
      return std::tuple{arg.bytes.data(), arg.lens.data(), arg.lens.size()};
    } else if constexpr (requires { arg.data()->m_raw; }) {
      using W = std::remove_cvref_t<decltype(*arg.data())>;
      using C = decltype(W::m_raw);
      static_assert(std::is_standard_layout_v<W> && sizeof(W) == sizeof(C));
      return std::tuple{reinterpret_cast<const C*>(arg.data()), arg.size()};
    } else if constexpr (decltype(std::span{arg})::extent == std::dynamic_extent) {
      return std::tuple{arg.data(), arg.size()};
    } else {
      return std::tuple{arg.data()};
    }
  }

  /**
   * Calls a function of the C interface that writes a value last.
   *
   * @param[in] fn   The function.
   * @param[in] args The arguments ahead of the value, each lowered.
   *
   * @return The wrapper of the value, nothing for a function that writes
   *         none, or the failure the status names.
   */
  template <typename T, typename F, typename... A>
  static tl::expected<T, Error> call(F fn, const A&... args)
  {
    if constexpr (std::is_void_v<T>) {
      const Status status{std::apply(fn, std::tuple_cat(lower(args)...))};
      if (status != Ok) {
        return tl::unexpected{static_cast<Error>(status)};
      }
      return {};
    } else {
      T out;
      return call<void>(fn, args..., raw(out)).map([&] { return std::move(out); });
    }
  }

  /**
   * Lays copies of the C values of wrappers end to end.
   *
   * @param[in] values The wrappers.
   *
   * @return The copies as the C interface takes a list of them, or the
   *         failure for a wrapper that was moved from.
   */
  template <typename R>
  static auto raws(const R& values)
  {
    tl::expected<FfiVector<std::remove_cvref_t<decltype(*raw(*values.begin()))>>, Error> out{};
    for (const auto& value : values) {
      if (raw(value) == nullptr) {
        return decltype(out){tl::unexpected{Invalid}};
      }
      out->push_back(*raw(value));
    }
    return out;
  }
};
} // namespace dashpay::_private
