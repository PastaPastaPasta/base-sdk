//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! The C exports `dashpay/pkc.h` declares, under the contracts it documents.

use crate::error::code;
use crate::public::PublicKey;
use crate::secret::SecretKey;

use dash_ffi_meta::memops::{array, emit, many, one};

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls_sk_from_bytes(bytes: *const u8, mod_order: bool, out: *mut SecretKey) -> i32 {
  // SAFETY: the caller's guarantees for `bytes` and `out`.
  code((|| unsafe {
    emit(out, SecretKey::from_bytes(array(bytes)?, mod_order)?)
  })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls_sk_from_seed(seed: *const u8, len: usize, out: *mut SecretKey) -> i32 {
  // SAFETY: the caller's guarantees for `seed` and `out`.
  code((|| unsafe { emit(out, SecretKey::from_seed(many(seed, len)?)?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls_sk_wipe(sk: *mut SecretKey) {
  // SAFETY: the caller's guarantee for `sk`.
  if let Some(sk) = unsafe { sk.as_mut() } {
    zeroize::Zeroize::zeroize(sk);
  }
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls_sk_to_pk(sk: *const SecretKey, out: *mut PublicKey) -> i32 {
  // SAFETY: the caller's guarantees for `sk` and `out`.
  code((|| unsafe { emit(out, one(sk)?.to_pk()?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls_pk_from_bytes(bytes: *const u8, out: *mut PublicKey) -> i32 {
  // SAFETY: the caller's guarantees for `bytes` and `out`.
  code((|| unsafe { emit(out, PublicKey::from_bytes(array(bytes)?)?) })())
}
