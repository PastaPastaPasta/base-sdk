//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

#include <cassert>
#include <exception>
#include <functional>
#include <type_traits>
#include <utility>

// Every macro the copy below defines is set aside around it. A copy the
// application includes for itself stands beside it, and the application's own
// settings, such as `TL_ASSERT`, stay out of this copy.
#pragma push_macro("TL_ASSERT")
#pragma push_macro("TL_CPLUSPLUS")
#pragma push_macro("TL_EXPECTED_11_CONSTEXPR")
#pragma push_macro("TL_EXPECTED_CXX14")
#pragma push_macro("TL_EXPECTED_EXCEPTIONS_ENABLED")
#pragma push_macro("TL_EXPECTED_GCC49")
#pragma push_macro("TL_EXPECTED_GCC49_CONSTEXPR")
#pragma push_macro("TL_EXPECTED_GCC54")
#pragma push_macro("TL_EXPECTED_GCC55")
#pragma push_macro("TL_EXPECTED_HPP")
#pragma push_macro("TL_EXPECTED_IS_TRIVIALLY_COPY_ASSIGNABLE")
#pragma push_macro("TL_EXPECTED_IS_TRIVIALLY_COPY_CONSTRUCTIBLE")
#pragma push_macro("TL_EXPECTED_IS_TRIVIALLY_DESTRUCTIBLE")
#pragma push_macro("TL_EXPECTED_LIFETIMEBOUND")
#pragma push_macro("TL_EXPECTED_MSVC2015")
#pragma push_macro("TL_EXPECTED_MSVC2015_CONSTEXPR")
#pragma push_macro("TL_EXPECTED_NODISCARD")
#pragma push_macro("TL_EXPECTED_NO_CONSTRR")
#pragma push_macro("TL_EXPECTED_THROW_EXCEPTION")
#pragma push_macro("TL_EXPECTED_VERSION_MAJOR")
#pragma push_macro("TL_EXPECTED_VERSION_MINOR")
#pragma push_macro("TL_EXPECTED_VERSION_PATCH")
#pragma push_macro("TL_GCC_LESS_8_TRIVIALLY_COPY_CONSTRUCTIBLE_MUTEX")
#pragma push_macro("TL_MONOSTATE_INPLACE_MUTEX")
#pragma push_macro("TL_TRAITS_LIBCXX_MEM_FN_WORKAROUND")
#pragma push_macro("TL_TRAITS_MUTEX")
#undef TL_ASSERT
#undef TL_CPLUSPLUS
#undef TL_EXPECTED_11_CONSTEXPR
#undef TL_EXPECTED_CXX14
#undef TL_EXPECTED_EXCEPTIONS_ENABLED
#undef TL_EXPECTED_GCC49
#undef TL_EXPECTED_GCC49_CONSTEXPR
#undef TL_EXPECTED_GCC54
#undef TL_EXPECTED_GCC55
#undef TL_EXPECTED_HPP
#undef TL_EXPECTED_IS_TRIVIALLY_COPY_ASSIGNABLE
#undef TL_EXPECTED_IS_TRIVIALLY_COPY_CONSTRUCTIBLE
#undef TL_EXPECTED_IS_TRIVIALLY_DESTRUCTIBLE
#undef TL_EXPECTED_LIFETIMEBOUND
#undef TL_EXPECTED_MSVC2015
#undef TL_EXPECTED_MSVC2015_CONSTEXPR
#undef TL_EXPECTED_NODISCARD
#undef TL_EXPECTED_NO_CONSTRR
#undef TL_EXPECTED_THROW_EXCEPTION
#undef TL_EXPECTED_VERSION_MAJOR
#undef TL_EXPECTED_VERSION_MINOR
#undef TL_EXPECTED_VERSION_PATCH
#undef TL_GCC_LESS_8_TRIVIALLY_COPY_CONSTRUCTIBLE_MUTEX
#undef TL_MONOSTATE_INPLACE_MUTEX
#undef TL_TRAITS_LIBCXX_MEM_FN_WORKAROUND
#undef TL_TRAITS_MUTEX

namespace dashpay::_private {
#include <dashpay/_private/tl/expected.hpp>
} // namespace dashpay::_private

#undef TL_ASSERT
#undef TL_CPLUSPLUS
#undef TL_EXPECTED_11_CONSTEXPR
#undef TL_EXPECTED_CXX14
#undef TL_EXPECTED_EXCEPTIONS_ENABLED
#undef TL_EXPECTED_GCC49
#undef TL_EXPECTED_GCC49_CONSTEXPR
#undef TL_EXPECTED_GCC54
#undef TL_EXPECTED_GCC55
#undef TL_EXPECTED_HPP
#undef TL_EXPECTED_IS_TRIVIALLY_COPY_ASSIGNABLE
#undef TL_EXPECTED_IS_TRIVIALLY_COPY_CONSTRUCTIBLE
#undef TL_EXPECTED_IS_TRIVIALLY_DESTRUCTIBLE
#undef TL_EXPECTED_LIFETIMEBOUND
#undef TL_EXPECTED_MSVC2015
#undef TL_EXPECTED_MSVC2015_CONSTEXPR
#undef TL_EXPECTED_NODISCARD
#undef TL_EXPECTED_NO_CONSTRR
#undef TL_EXPECTED_THROW_EXCEPTION
#undef TL_EXPECTED_VERSION_MAJOR
#undef TL_EXPECTED_VERSION_MINOR
#undef TL_EXPECTED_VERSION_PATCH
#undef TL_GCC_LESS_8_TRIVIALLY_COPY_CONSTRUCTIBLE_MUTEX
#undef TL_MONOSTATE_INPLACE_MUTEX
#undef TL_TRAITS_LIBCXX_MEM_FN_WORKAROUND
#undef TL_TRAITS_MUTEX
#pragma pop_macro("TL_ASSERT")
#pragma pop_macro("TL_CPLUSPLUS")
#pragma pop_macro("TL_EXPECTED_11_CONSTEXPR")
#pragma pop_macro("TL_EXPECTED_CXX14")
#pragma pop_macro("TL_EXPECTED_EXCEPTIONS_ENABLED")
#pragma pop_macro("TL_EXPECTED_GCC49")
#pragma pop_macro("TL_EXPECTED_GCC49_CONSTEXPR")
#pragma pop_macro("TL_EXPECTED_GCC54")
#pragma pop_macro("TL_EXPECTED_GCC55")
#pragma pop_macro("TL_EXPECTED_HPP")
#pragma pop_macro("TL_EXPECTED_IS_TRIVIALLY_COPY_ASSIGNABLE")
#pragma pop_macro("TL_EXPECTED_IS_TRIVIALLY_COPY_CONSTRUCTIBLE")
#pragma pop_macro("TL_EXPECTED_IS_TRIVIALLY_DESTRUCTIBLE")
#pragma pop_macro("TL_EXPECTED_LIFETIMEBOUND")
#pragma pop_macro("TL_EXPECTED_MSVC2015")
#pragma pop_macro("TL_EXPECTED_MSVC2015_CONSTEXPR")
#pragma pop_macro("TL_EXPECTED_NODISCARD")
#pragma pop_macro("TL_EXPECTED_NO_CONSTRR")
#pragma pop_macro("TL_EXPECTED_THROW_EXCEPTION")
#pragma pop_macro("TL_EXPECTED_VERSION_MAJOR")
#pragma pop_macro("TL_EXPECTED_VERSION_MINOR")
#pragma pop_macro("TL_EXPECTED_VERSION_PATCH")
#pragma pop_macro("TL_GCC_LESS_8_TRIVIALLY_COPY_CONSTRUCTIBLE_MUTEX")
#pragma pop_macro("TL_MONOSTATE_INPLACE_MUTEX")
#pragma pop_macro("TL_TRAITS_LIBCXX_MEM_FN_WORKAROUND")
#pragma pop_macro("TL_TRAITS_MUTEX")
