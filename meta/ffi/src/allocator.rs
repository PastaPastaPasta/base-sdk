//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Allocator declared in headers, wipes on release.

use crate::prelude::*;

use zeroize::Zeroize;

use core::{alloc::Layout, mem::MaybeUninit, ptr, slice};

/// Allocates `size` zeroed bytes aligned to `align`.
///
/// Returns null for a zero `size`, for an `align` that is zero or no power of
/// two, for a size that overflows once rounded up to `align`, and when memory
/// runs out.
#[no_mangle]
pub extern "C" fn dashpay_alloc(size: usize, align: usize) -> *mut u8 {
  match Layout::from_size_align(size, align) {
    // SAFETY: the layout has a nonzero size.
    Ok(layout) if size != 0 => unsafe { alloc_zeroed(layout) },
    _ => ptr::null_mut(),
  }
}

/// Zeroes `size` bytes at `ptr` with writes the compiler keeps, then releases
/// them. A null `ptr` has no effect.
///
/// # Safety
///
/// Unless null, `ptr` came from [`dashpay_alloc`] with this `size` and `align`
/// and has not been released since. Its bytes may be uninitialised.
#[no_mangle]
pub unsafe extern "C" fn dashpay_free(ptr: *mut u8, size: usize, align: usize) {
  if ptr.is_null() {
    return;
  }
  // SAFETY: the caller passes the `size` writable bytes of one live
  // allocation, which may be uninitialised.
  unsafe { slice::from_raw_parts_mut(ptr.cast::<MaybeUninit<u8>>(), size) }.zeroize();
  // SAFETY: the caller passes the size and alignment the allocation was made
  // with, which `dashpay_alloc` accepted as a layout.
  unsafe { dealloc(ptr, Layout::from_size_align_unchecked(size, align)) };
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn allocation_is_zeroed_and_aligned() {
    let ptr = dashpay_alloc(64, 16);
    assert!(!ptr.is_null());
    assert_eq!(ptr.align_offset(16), 0);
    // SAFETY: the allocation holds 64 readable bytes.
    assert!(unsafe { slice::from_raw_parts(ptr, 64) }.iter().all(|b| *b == 0));
    // SAFETY: `ptr` came from `dashpay_alloc` with this size and alignment.
    unsafe { dashpay_free(ptr, 64, 16) };
  }

  #[test]
  fn refuses_layouts_no_allocation_has() {
    assert!(dashpay_alloc(0, 1).is_null());
    assert!(dashpay_alloc(8, 0).is_null());
    assert!(dashpay_alloc(8, 3).is_null());
    assert!(dashpay_alloc(usize::MAX, 8).is_null());
    // SAFETY: a null pointer has no effect.
    unsafe { dashpay_free(ptr::null_mut(), 8, 8) };
  }
}
