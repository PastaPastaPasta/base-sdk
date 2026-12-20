//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! C-compatible symbols exported.

use dash_ffi_meta::{memops, FfiInvalidInput};
use dash_pow::__deps::digest::{Digest, Update};
use dash_pow::X11;

use core::ffi::c_void;
use core::ptr;

/// Bytes in an hash digest, as `DASHPOW_SIZE`.
const DIGEST_SIZE: usize = 32;

/// `dashpow_context`, storage the caller allocates for an `X11`.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[repr(C)]
pub struct Context {
  opaque: [u64; 32],
}

/// The `dashpow_status` a call returns, zero on success.
fn code(result: Result<(), FfiInvalidInput>) -> i32 {
  match result {
    Ok(()) => 0,
    Err(FfiInvalidInput) => 1,
  }
}

/// Prepares `cc` for a new message.
///
/// # Safety
///
/// Unless null, `cc` points to a writable `dashpow_context`.
#[no_mangle]
pub unsafe extern "C" fn dashpow_open(cc: *mut Context) -> i32 {
  // SAFETY: the context is writable, large enough and aligned for an `X11`,
  // as `assertions` checks. Its earlier contents are plain bytes.
  code(unsafe { memops::emit(cc.cast::<X11>(), X11::default()) })
}

/// Feeds `len` bytes at `data` to the message in `cc`.
///
/// # Safety
///
/// Unless null, `cc` is a context `dashpow_open` prepared. Unless `len` is
/// zero or `data` is null, `data` points to `len` readable bytes outside `cc`.
#[no_mangle]
pub unsafe extern "C" fn dashpow(cc: *mut Context, data: *const c_void, len: usize) -> i32 {
  // SAFETY: `dashpow_open` placed an `X11` in the context, which the caller
  // borrows to no one else for the call. The bytes at `data` lie outside it.
  code((|| unsafe {
    let hasher = memops::one_mut(cc.cast::<X11>())?;
    Update::update(hasher, memops::many(data.cast::<u8>(), len)?);
    Ok(())
  })())
}

/// Writes the digest of the message in `cc` to `dst`, then prepares `cc` for
/// a new message.
///
/// # Safety
///
/// Unless null, `cc` is a context `dashpow_open` prepared, and `dst` points
/// to 32 writable bytes outside `cc`.
#[no_mangle]
pub unsafe extern "C" fn dashpow_close(cc: *mut Context, dst: *mut c_void) -> i32 {
  // SAFETY: as in `dashpow`, and the digest is a local array, which `dst`
  // never overlaps.
  code((|| unsafe {
    let hasher = memops::one_mut(cc.cast::<X11>())?;
    // A null `dst` leaves the message in progress intact.
    if dst.is_null() {
      return Err(FfiInvalidInput);
    }
    let digest = core::mem::take(hasher).finalize();
    ptr::copy_nonoverlapping(digest.as_ptr(), dst.cast::<u8>(), DIGEST_SIZE);
    Ok(())
  })())
}

#[cfg(test)]
mod tests {
  use super::{dashpow, dashpow_close, dashpow_open, Context, DIGEST_SIZE};

  use dash_pow::__deps::digest::Digest;
  use dash_pow::X11;

  use core::mem::MaybeUninit;
  use core::ptr;

  /// Hashes a message in chunks, then an empty message after the reset.
  #[test]
  fn chunked_and_reset_match_one_shot() {
    let message = b"The quick brown fox jumps over the lazy dog";
    let mut cc = MaybeUninit::<Context>::uninit();
    let mut first = [0_u8; DIGEST_SIZE];
    let mut second = [0_u8; DIGEST_SIZE];
    // SAFETY: `cc` is a writable context, each chunk is readable, and both
    // digests are 32 writable bytes outside `cc`.
    unsafe {
      assert_eq!(dashpow_open(cc.as_mut_ptr()), 0);
      assert_eq!(dashpow(cc.as_mut_ptr(), ptr::null(), 0), 0);
      for chunk in message.chunks(7) {
        assert_eq!(dashpow(cc.as_mut_ptr(), chunk.as_ptr().cast(), chunk.len()), 0);
      }
      assert_eq!(dashpow_close(cc.as_mut_ptr(), first.as_mut_ptr().cast()), 0);
      assert_eq!(dashpow_close(cc.as_mut_ptr(), second.as_mut_ptr().cast()), 0);
    }
    assert_eq!(first[..], X11::digest(message)[..]);
    assert_eq!(second[..], X11::digest([])[..]);
  }

  /// Refuses null pointers, and leaves the message in progress intact.
  #[test]
  fn contract_violations_are_refused() {
    let mut cc = MaybeUninit::<Context>::uninit();
    let mut digest = [0_u8; DIGEST_SIZE];
    // SAFETY: every null pointer is refused before use, and `cc` and `digest`
    // are as in `chunked_and_reset_match_one_shot`.
    unsafe {
      assert_eq!(dashpow_open(ptr::null_mut()), 1);
      assert_eq!(dashpow(ptr::null_mut(), b"abc".as_ptr().cast(), 3), 1);
      assert_eq!(dashpow_close(ptr::null_mut(), digest.as_mut_ptr().cast()), 1);
      assert_eq!(dashpow_open(cc.as_mut_ptr()), 0);
      assert_eq!(dashpow(cc.as_mut_ptr(), b"abc".as_ptr().cast(), 3), 0);
      assert_eq!(dashpow(cc.as_mut_ptr(), ptr::null(), 1), 1);
      assert_eq!(dashpow_close(cc.as_mut_ptr(), ptr::null_mut()), 1);
      assert_eq!(dashpow_close(cc.as_mut_ptr(), digest.as_mut_ptr().cast()), 0);
    }
    assert_eq!(digest[..], X11::digest(b"abc")[..]);
  }
}
