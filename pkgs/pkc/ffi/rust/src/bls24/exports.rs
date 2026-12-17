//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Exports declared in headers for downstream use.

use crate::bls24::public::PublicKey;
use crate::bls24::secret::SecretKey;
use crate::bls24::signature::Signature;
use crate::status::code;

use dash_ffi_meta::memops::{array, emit, many, one, wipe};
use getrandom::SysRng;
use rand_core::UnwrapErr;

/// Exports functions of the C interface, each returning the status of its
/// body, which runs under the contract defined in the headers.
macro_rules! export {
  ($(fn $name:ident($($arg:ident: $ty:ty),* $(,)?) { $($body:tt)* })*) => {$(
    #[no_mangle]
    pub unsafe extern "C" fn $name($($arg: $ty),*) -> i32 {
      // SAFETY: the caller's guarantees for every pointer the function takes.
      code((|| unsafe { $($body)* })())
    }
  )*};
}

export! {
  fn dashpkc_bls24_sk_from_bytes(bytes: *const u8, out: *mut SecretKey) {
    emit(out, SecretKey::from_bytes(array(bytes)?)?)
  }

  fn dashpkc_bls24_sk_from_ikm(ikm: *const u8, len: usize, out: *mut SecretKey) {
    emit(out, SecretKey::from_ikm(many(ikm, len)?)?)
  }
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sk_generate(out: *mut SecretKey) -> i32 {
  // SAFETY: the caller's guarantee for `out`.
  code(unsafe { emit(out, SecretKey::generate(&mut UnwrapErr(SysRng))) })
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sk_zeroize(sk: *mut SecretKey) {
  // SAFETY: the caller's guarantee for `sk`, whose key may be unset.
  unsafe { wipe(sk) };
}

export! {
  fn dashpkc_bls24_sk_public_key(sk: *const SecretKey, out: *mut PublicKey) {
    emit(out, one(sk)?.public_key()?)
  }

  fn dashpkc_bls24_sk_verify_pubkey(sk: *const SecretKey, pk: *const PublicKey) {
    one(sk)?.verify_pubkey(one(pk)?)
  }

  fn dashpkc_bls24_pk_from_bytes(bytes: *const u8, out: *mut PublicKey) {
    emit(out, PublicKey::from_bytes(array(bytes)?)?)
  }

  fn dashpkc_bls24_sig_from_bytes(bytes: *const u8, out: *mut Signature) {
    emit(out, Signature::from_bytes(array(bytes)?)?)
  }
}
