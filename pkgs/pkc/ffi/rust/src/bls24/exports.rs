//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Exports declared in headers for downstream use.

use crate::bls::id::ShareId;
use crate::bls24::public::PublicKey;
use crate::bls24::secret::SecretKey;
use crate::bls24::signature::Signature;
use crate::status::code;

use dash_ffi_meta::memops::{array, emit, emit_all, many, messages, one, wipe};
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

export! {
  fn dashpkc_bls24_sk_sign_digest(sk: *const SecretKey, digest: *const u8, out: *mut Signature) {
    emit(out, one(sk)?.sign_digest(array(digest)?)?)
  }

  fn dashpkc_bls24_sk_sign_message(sk: *const SecretKey, msg: *const u8, len: usize, out: *mut Signature) {
    emit(out, one(sk)?.sign_message(many(msg, len)?)?)
  }

  fn dashpkc_bls24_sk_prove_possession(sk: *const SecretKey, out: *mut Signature) {
    emit(out, one(sk)?.prove_possession()?)
  }

  fn dashpkc_bls24_pk_verify_digest(pk: *const PublicKey, digest: *const u8, sig: *const Signature) {
    one(pk)?.verify_digest(array(digest)?, one(sig)?)
  }

  fn dashpkc_bls24_pk_verify_message(pk: *const PublicKey, msg: *const u8, len: usize, sig: *const Signature) {
    one(pk)?.verify_message(many(msg, len)?, one(sig)?)
  }

  fn dashpkc_bls24_pk_verify_possession(pk: *const PublicKey, pop: *const Signature) {
    one(pk)?.verify_possession(one(pop)?)
  }
}

export! {
  fn dashpkc_bls24_sk_add_tweak(sk: *const SecretKey, tweak: *const u8, out: *mut SecretKey) {
    emit(out, one(sk)?.add_tweak(array(tweak)?)?)
  }

  fn dashpkc_bls24_sk_mul_tweak(sk: *const SecretKey, tweak: *const u8, out: *mut SecretKey) {
    emit(out, one(sk)?.mul_tweak(array(tweak)?)?)
  }

  fn dashpkc_bls24_sk_negate(sk: *const SecretKey, out: *mut SecretKey) {
    emit(out, one(sk)?.negate()?)
  }

  fn dashpkc_bls24_pk_add_tweak(pk: *const PublicKey, tweak: *const u8, out: *mut PublicKey) {
    emit(out, one(pk)?.add_tweak(array(tweak)?)?)
  }

  fn dashpkc_bls24_pk_mul_tweak(pk: *const PublicKey, tweak: *const u8, out: *mut PublicKey) {
    emit(out, one(pk)?.mul_tweak(array(tweak)?)?)
  }

  fn dashpkc_bls24_pk_negate(pk: *const PublicKey, out: *mut PublicKey) {
    emit(out, one(pk)?.negate()?)
  }
}

export! {
  fn dashpkc_bls24_sk_aggregate(sks: *const SecretKey, n: usize, out: *mut SecretKey) {
    emit(out, SecretKey::aggregate(many(sks, n)?)?)
  }

  fn dashpkc_bls24_pk_aggregate(pks: *const PublicKey, n: usize, out: *mut PublicKey) {
    emit(out, PublicKey::aggregate(many(pks, n)?)?)
  }

  fn dashpkc_bls24_sig_aggregate(sigs: *const Signature, n: usize, out: *mut Signature) {
    emit(out, Signature::aggregate(many(sigs, n)?)?)
  }

  fn dashpkc_bls24_sig_sub_insecure(sig: *const Signature, other: *const Signature, out: *mut Signature) {
    emit(out, one(sig)?.sub_insecure(one(other)?)?)
  }

  fn dashpkc_bls24_sig_verify_aggregates_digests(
    sig: *const Signature,
    digests: *const u8,
    n_digests: usize,
    pks: *const PublicKey,
    n_pks: usize,
  ) {
    one(sig)?.verify_aggregates_digests(many(digests.cast::<[u8; 32]>(), n_digests)?, many(pks, n_pks)?)
  }

  fn dashpkc_bls24_sig_verify_aggregates_messages(
    sig: *const Signature,
    msgs: *const u8,
    msg_lens: *const usize,
    n_msgs: usize,
    pks: *const PublicKey,
    n_pks: usize,
  ) {
    one(sig)?.verify_aggregates_messages(&messages(msgs, msg_lens, n_msgs)?, many(pks, n_pks)?)
  }

  fn dashpkc_bls24_sig_fast_verify_aggregates_digest(
    sig: *const Signature,
    digest: *const u8,
    pks: *const PublicKey,
    n_pks: usize,
  ) {
    one(sig)?.fast_verify_aggregates_digest(array(digest)?, many(pks, n_pks)?)
  }

  fn dashpkc_bls24_sig_fast_verify_aggregates_message(
    sig: *const Signature,
    msg: *const u8,
    len: usize,
    pks: *const PublicKey,
    n_pks: usize,
  ) {
    one(sig)?.fast_verify_aggregates_message(many(msg, len)?, many(pks, n_pks)?)
  }
}

export! {
  fn dashpkc_bls24_sk_split(
    sk: *const SecretKey,
    threshold: usize,
    ids: *const ShareId,
    n: usize,
    out: *mut SecretKey,
  ) {
    let shares = one(sk)?.split(threshold, many(ids, n)?, &mut UnwrapErr(SysRng))?;
    emit_all(out, &shares)
  }

  fn dashpkc_bls24_sk_derive_share(sks: *const SecretKey, n: usize, id: *const ShareId, out: *mut SecretKey) {
    emit(out, SecretKey::derive_share(many(sks, n)?, one(id)?)?)
  }

  fn dashpkc_bls24_sk_recover_shares(sks: *const SecretKey, ids: *const ShareId, n: usize, out: *mut SecretKey) {
    emit(out, SecretKey::recover_shares(many(sks, n)?, many(ids, n)?)?)
  }

  fn dashpkc_bls24_pk_derive_share(pks: *const PublicKey, n: usize, id: *const ShareId, out: *mut PublicKey) {
    emit(out, PublicKey::derive_share(many(pks, n)?, one(id)?)?)
  }

  fn dashpkc_bls24_pk_recover_shares(pks: *const PublicKey, ids: *const ShareId, n: usize, out: *mut PublicKey) {
    emit(out, PublicKey::recover_shares(many(pks, n)?, many(ids, n)?)?)
  }

  fn dashpkc_bls24_sig_derive_share(sigs: *const Signature, n: usize, id: *const ShareId, out: *mut Signature) {
    emit(out, Signature::derive_share(many(sigs, n)?, one(id)?)?)
  }

  fn dashpkc_bls24_sig_recover_shares(sigs: *const Signature, ids: *const ShareId, n: usize, out: *mut Signature) {
    emit(out, Signature::recover_shares(many(sigs, n)?, many(ids, n)?)?)
  }
}
