//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Benchmarks for the `mldsa` (ML-DSA-65) feature

use crate::common::mldsa::{ALICE_SK, MSG};

use dash_pkc::mldsa::{MlDsaCtxStr, MlDsaPublicKey, MlDsaSecretKey, MlDsaSignature};

#[divan::bench]
fn keygen(bencher: divan::Bencher) {
  bencher
    .counter(divan::counter::ItemsCount::new(1u32))
    .bench(|| MlDsaSecretKey::from_bytes(&ALICE_SK));
}

#[divan::bench]
fn sign(bencher: divan::Bencher) {
  let sk = MlDsaSecretKey::from_bytes(&ALICE_SK);
  bencher
    .counter(divan::counter::ItemsCount::new(1u32))
    .bench(|| sk.sign_message(MSG, MlDsaCtxStr::default()).unwrap());
}

#[divan::bench]
fn verify(bencher: divan::Bencher) {
  let sk = MlDsaSecretKey::from_bytes(&ALICE_SK);
  let pk = sk.public_key();
  let sig = sk.sign_message(MSG, MlDsaCtxStr::default()).unwrap();
  bencher
    .counter(divan::counter::ItemsCount::new(1u32))
    .bench(|| pk.verify_message(MSG, MlDsaCtxStr::default(), &sig).unwrap());
}

#[divan::bench]
fn deser_public_key(bencher: divan::Bencher) {
  let bytes = MlDsaSecretKey::from_bytes(&ALICE_SK).public_key().to_bytes();
  bencher
    .counter(divan::counter::ItemsCount::new(1u32))
    .bench(|| MlDsaPublicKey::from_bytes(&bytes));
}

#[divan::bench]
fn deser_signature(bencher: divan::Bencher) {
  let bytes = MlDsaSecretKey::from_bytes(&ALICE_SK)
    .sign_message(MSG, MlDsaCtxStr::default())
    .unwrap()
    .to_bytes();
  bencher
    .counter(divan::counter::ItemsCount::new(1u32))
    .bench(|| MlDsaSignature::from_bytes(&bytes).unwrap());
}
