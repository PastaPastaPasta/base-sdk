//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

/** Marks a function the library exports. */
#if defined(DASHPAY_STATIC)
#define DASHPAY_EXPORT
#elif defined(_WIN32) || defined(__CYGWIN__)
#define DASHPAY_EXPORT __declspec(dllimport)
#elif defined(__GNUC__) || defined(__clang__)
#define DASHPAY_EXPORT __attribute__((visibility("default")))
#else
#define DASHPAY_EXPORT
#endif // defined(DASHPAY_STATIC)

/** Warns when what a function returns outlives the object it borrows from. */
#if defined(__cplusplus) && defined(__clang__)
#define DASHPAY_LIFETIMEBOUND [[clang::lifetimebound]]
#else
#define DASHPAY_LIFETIMEBOUND
#endif // defined(__cplusplus) && defined(__clang__)

/** Warns when a caller discards the result of a function. */
#if defined(__cplusplus) && \
  (__cplusplus >= 201703L || (defined(_MSVC_LANG) && _MSVC_LANG >= 201703L))
#define DASHPAY_NODISCARD [[nodiscard]]
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 202311L
#define DASHPAY_NODISCARD [[nodiscard]]
#elif defined(__GNUC__) || defined(__clang__)
#define DASHPAY_NODISCARD __attribute__((warn_unused_result))
#else
#define DASHPAY_NODISCARD
#endif // defined(__cplusplus) && (__cplusplus >= 201703L || ...)

/** Asserts a constant expression at compile time. */
#if defined(__cplusplus)
#define DASHPAY_STATIC_ASSERT static_assert
#else
#define DASHPAY_STATIC_ASSERT _Static_assert
#endif // defined(__cplusplus)
