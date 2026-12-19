//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Borrows and writes through raw pointers.

use crate::error::FfiInvalidInput;
use crate::prelude::*;

use zeroize::Zeroize;

use core::{mem, ptr, slice};

/// Borrows one value.
///
/// # Errors
///
/// Returns `FfiInvalidInput` when `src` is null.
///
/// # Safety
///
/// Unless null, `src` points to a readable, aligned `T`.
pub unsafe fn one<'a, T>(src: *const T) -> Result<&'a T, FfiInvalidInput> {
  // SAFETY: the caller's guarantee for a non-null `src`.
  unsafe { src.as_ref() }.ok_or(FfiInvalidInput)
}

/// Borrows one value for writing.
///
/// # Errors
///
/// Returns `FfiInvalidInput` when `src` is null.
///
/// # Safety
///
/// Unless null, `src` points to a writable, aligned `T` that nothing else
/// borrows for `'a`.
pub unsafe fn one_mut<'a, T>(src: *mut T) -> Result<&'a mut T, FfiInvalidInput> {
  // SAFETY: the caller's guarantee for a non-null `src`.
  unsafe { src.as_mut() }.ok_or(FfiInvalidInput)
}

/// Borrows `N` bytes.
///
/// # Errors
///
/// Returns `FfiInvalidInput` when `src` is null.
///
/// # Safety
///
/// Unless null, `src` points to `N` readable bytes.
pub unsafe fn array<'a, const N: usize>(src: *const u8) -> Result<&'a [u8; N], FfiInvalidInput> {
  // SAFETY: the caller's guarantee, and `[u8; N]` has the alignment of `u8`.
  unsafe { one(src.cast::<[u8; N]>()) }
}

/// Borrows `n` values laid end to end.
///
/// # Errors
///
/// Returns `FfiInvalidInput` when `src` is null for a nonzero `n`, or when `n`
/// values span more than `isize::MAX` bytes.
///
/// # Safety
///
/// Unless `n` is zero or `src` is null, `src` points to `n` readable, aligned
/// values of `T`.
pub unsafe fn many<'a, T>(src: *const T, n: usize) -> Result<&'a [T], FfiInvalidInput> {
  if n == 0 {
    return Ok(&[]);
  }
  if src.is_null()
    || n
      .checked_mul(mem::size_of::<T>())
      .is_none_or(|len| len > isize::MAX as usize)
  {
    return Err(FfiInvalidInput);
  }
  // SAFETY: the caller passes `n` readable, aligned values.
  Ok(unsafe { slice::from_raw_parts(src, n) })
}

/// Splits `n` messages laid end to end by their lengths.
///
/// # Errors
///
/// Returns `FfiInvalidInput` as [`many`] does for `lens` or `msgs`, or when the
/// lengths overflow `usize`.
///
/// # Safety
///
/// As [`many`] for `lens`, and unless the lengths sum to zero, `msgs` points to
/// as many readable bytes as the lengths sum to.
pub unsafe fn messages<'a>(msgs: *const u8, lens: *const usize, n: usize) -> Result<Vec<&'a [u8]>, FfiInvalidInput> {
  // SAFETY: the caller's guarantee for `lens`.
  let lens = unsafe { many(lens, n) }?;
  let total = lens
    .iter()
    .try_fold(0usize, |acc, len| acc.checked_add(*len))
    .ok_or(FfiInvalidInput)?;
  // SAFETY: the caller passes the messages back to back, `total` bytes.
  let mut rest = unsafe { many(msgs, total) }?;
  let mut split = Vec::with_capacity(n);
  for len in lens {
    let (head, tail) = rest.split_at_checked(*len).ok_or(FfiInvalidInput)?;
    split.push(head);
    rest = tail;
  }
  Ok(split)
}

/// Writes a clone of `value` to the caller's slot, then drops `value`.
///
/// # Errors
///
/// Returns `FfiInvalidInput`, as the caller's error type, when `dst` is null.
///
/// # Safety
///
/// Unless null, `dst` points to a writable, aligned `T`. The clone overwrites
/// its earlier contents without dropping them.
pub unsafe fn emit<T: Clone, E: From<FfiInvalidInput>>(dst: *mut T, value: T) -> Result<(), E> {
  if dst.is_null() {
    return Err(FfiInvalidInput.into());
  }
  // SAFETY: the caller passes a writable, aligned `T`.
  unsafe { ptr::write(dst, value.clone()) };
  // The slot owns its clone, so dropping `value` frees nothing the slot holds.
  // A value that wipes itself on drop, such as a secret key, wipes this copy.
  drop(value);
  Ok(())
}

/// Writes a clone of each of `values` to the caller's slots, in order.
///
/// # Errors
///
/// Returns `FfiInvalidInput`, as the caller's error type, when `dst` is null
/// for nonempty `values`.
///
/// # Safety
///
/// Unless `values` is empty or `dst` is null, `dst` points to `values.len()`
/// writable, aligned slots of `T`. The clones overwrite their earlier contents
/// without dropping them.
pub unsafe fn emit_all<T: Clone, E: From<FfiInvalidInput>>(dst: *mut T, values: &[T]) -> Result<(), E> {
  if values.is_empty() {
    return Ok(());
  }
  if dst.is_null() {
    return Err(FfiInvalidInput.into());
  }
  for (i, value) in values.iter().enumerate() {
    // SAFETY: the caller passes `values.len()` writable, aligned slots.
    unsafe { ptr::write(dst.add(i), value.clone()) };
  }
  Ok(())
}

/// Writes zeros over every byte of the caller's slot, unless `dst` is null.
///
/// # Safety
///
/// Unless null, `dst` points to the writable bytes of a `T`, which may be
/// uninitialised and which nothing else accesses during the call. Whatever
/// `T` owns beyond those bytes is neither dropped nor wiped.
pub unsafe fn wipe<T>(dst: *mut T) {
  if dst.is_null() {
    return;
  }
  // SAFETY: the caller passes the writable bytes of a `T`, taken as bytes that
  // may be uninitialised.
  unsafe { slice::from_raw_parts_mut(dst.cast::<mem::MaybeUninit<u8>>(), mem::size_of::<T>()) }.zeroize();
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::{array, emit, emit_all, many, messages, one, one_mut, wipe};
  use crate::error::FfiInvalidInput;
  use crate::prelude::*;

  use core::mem::MaybeUninit;
  use core::ptr;

  #[test]
  fn null_inputs_are_refused_unless_empty() {
    // SAFETY: a null pointer is never read, and a zero count reads nothing.
    unsafe {
      assert_eq!(one::<u32>(ptr::null()), Err(FfiInvalidInput));
      assert_eq!(one_mut::<u32>(ptr::null_mut()), Err(FfiInvalidInput));
      assert_eq!(array::<4>(ptr::null()), Err(FfiInvalidInput));
      assert_eq!(many::<u32>(ptr::null(), 1), Err(FfiInvalidInput));
      assert_eq!(many::<u32>(ptr::null(), 0), Ok(&[][..]));
    }
  }

  #[test]
  fn counts_past_isize_are_refused() {
    let item = [0u64];
    // SAFETY: the count is refused before anything is read.
    let result = unsafe { many(item.as_ptr(), isize::MAX as usize / 8 + 1) };
    assert_eq!(result, Err(FfiInvalidInput));
  }

  #[test]
  fn messages_split_back_to_back() {
    let all = *b"abcdef";
    let lens = [2usize, 0, 4];
    // SAFETY: the lengths sum to the six bytes of `all`.
    let split = unsafe { messages(all.as_ptr(), lens.as_ptr(), lens.len()) }.unwrap();
    assert_eq!(split, [&b"ab"[..], b"", b"cdef"]);
  }

  #[test]
  fn message_lengths_overflowing_usize_are_refused() {
    let all = [0u8];
    let lens = [usize::MAX, 1];
    // SAFETY: the sum overflows before any message is read.
    let result = unsafe { messages(all.as_ptr(), lens.as_ptr(), lens.len()) };
    assert_eq!(result, Err(FfiInvalidInput));
  }

  #[test]
  fn emit_writes_through_and_refuses_null() {
    let mut slot = 0u32;
    // SAFETY: `slot` is a writable, aligned `u32`, and a null slot is refused
    // before any write.
    unsafe {
      emit::<_, FfiInvalidInput>(&raw mut slot, 7u32).unwrap();
      assert_eq!(
        emit::<_, FfiInvalidInput>(ptr::null_mut::<u32>(), 7u32),
        Err(FfiInvalidInput)
      );
    }
    assert_eq!(slot, 7);
  }

  #[test]
  fn emit_leaves_owning_values_whole() {
    let mut slot = MaybeUninit::<Vec<u8>>::uninit();
    // SAFETY: `slot` is a writable, aligned `Vec`, which `emit` initialises.
    let slot = unsafe {
      emit::<_, FfiInvalidInput>(slot.as_mut_ptr(), Vec::from([1, 2, 3])).unwrap();
      slot.assume_init()
    };
    assert_eq!(slot, [1, 2, 3]);
  }

  #[test]
  fn emit_all_writes_each_slot_and_refuses_null() {
    let mut slots = [0u32; 3];
    // SAFETY: `slots` holds three writable, aligned `u32`s, a null slot is
    // refused before any write, and nothing is written for no values.
    unsafe {
      emit_all::<_, FfiInvalidInput>(slots.as_mut_ptr(), &[7u32, 8, 9]).unwrap();
      assert_eq!(
        emit_all::<_, FfiInvalidInput>(ptr::null_mut::<u32>(), &[7u32]),
        Err(FfiInvalidInput)
      );
      emit_all::<u32, FfiInvalidInput>(ptr::null_mut(), &[]).unwrap();
    }
    assert_eq!(slots, [7, 8, 9]);
  }

  #[test]
  fn wipe_zeroes_a_slot_and_ignores_null() {
    let mut slot = MaybeUninit::new([0xaa_u8; 4]);
    // SAFETY: `slot` holds four writable bytes, and null is accepted.
    unsafe {
      wipe(slot.as_mut_ptr());
      wipe(ptr::null_mut::<[u8; 4]>());
    }
    // SAFETY: `wipe` wrote every byte of `slot`.
    assert_eq!(unsafe { slot.assume_init() }, [0; 4]);
  }
}
