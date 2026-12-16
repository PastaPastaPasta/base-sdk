//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

#include <dashpay/_private/macros.h>

#include <stddef.h>

#if defined(__cplusplus)
extern "C" {
#endif // defined(__cplusplus)

/**
 * Allocates zeroed memory the library owns.
 *
 * @param[in] size  The bytes to allocate.
 * @param[in] align The alignment of the memory, a power of two.
 *
 * @return The memory, or NULL for a zero size, another alignment, a size that
 *         overflows once rounded up to the alignment, or exhausted memory.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT void* dashpay_alloc(size_t size, size_t align);

/**
 * Zeroes memory with writes the compiler keeps, then releases it.
 *
 * @param[in] ptr   The memory dashpay_alloc returned, or NULL for no effect.
 * @param[in] size  The size the memory was allocated with.
 * @param[in] align The alignment the memory was allocated with.
 */
DASHPAY_EXPORT void dashpay_free(void* ptr, size_t size, size_t align);

#if defined(__cplusplus)
} // extern "C"

#include <limits>
#include <memory>
#include <new>
#include <vector>

namespace dashpay::_private {
/** Allocates from the library for standard containers of secrets. */
template <typename T>
class FfiAllocator
{
public:
  constexpr FfiAllocator() = default;

  /**
   * Converts from the allocator of another type, which holds no state.
   */
  template <typename U>
  constexpr FfiAllocator(const FfiAllocator<U>&)
  {
  }

public:
  using value_type = T;

  /** Every allocator of the library releases what another allocated. */
  template <typename U>
  friend constexpr bool operator==(const FfiAllocator&, const FfiAllocator<U>&)
  {
    return true;
  }

  /**
   * Allocates zeroed room for values.
   *
   * @param[in] n The count of values.
   *
   * @return The room, which holds no value yet.
   */
  [[nodiscard]] T* allocate(size_t n)
  {
    if (n > std::numeric_limits<size_t>::max() / sizeof(T)) {
      throw std::bad_array_new_length{};
    }
    void* const room{dashpay_alloc(/*size=*/n * sizeof(T), /*align=*/alignof(T))};
    if (room == nullptr) {
      throw std::bad_alloc{};
    }
    return static_cast<T*>(room);
  }

  /**
   * Releases the room of values.
   *
   * @param[in] room The room allocate returned.
   * @param[in] n    The count of values allocate was asked for.
   */
  void deallocate(T* room, size_t n)
  {
    dashpay_free(/*ptr=*/room, /*size=*/n * sizeof(T), /*align=*/alignof(T));
  }
};

/** A vector the library allocates. */
template <typename T>
using FfiVector = std::vector<T, FfiAllocator<T>>;

/** Releases one value the library allocated. */
template <typename T>
struct FfiDeleter {
  /**
   * Releases the value.
   *
   * @param[in] value The value ffi_box allocated.
   */
  void operator()(T* value) const
  {
    dashpay_free(/*ptr=*/value, /*size=*/sizeof(T), /*align=*/alignof(T));
  }
};

/** Owns one value the library allocated. */
template <typename T>
using FfiBox = std::unique_ptr<T, FfiDeleter<T>>;

/**
 * Allocates one zeroed value of a C type.
 *
 * @return The owner of the value.
 */
template <typename T>
[[nodiscard]] FfiBox<T> ffi_box()
{
  return FfiBox<T>{new (FfiAllocator<T>{}.allocate(/*n=*/1)) T{}};
}
} // namespace dashpay::_private
#endif // defined(__cplusplus)
