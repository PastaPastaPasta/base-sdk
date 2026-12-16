//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Benchmarks for the `slhdsa` (SLH-DSA-SHA2-128s) feature

use crate::common::slhdsa::{ALICE_SK, MSG};

use dash_pkc::slhdsa::{SlhDsaCtxStr, SlhDsaPublicKey, SlhDsaSecretKey, SlhDsaSignature};

#[divan::bench]
fn keygen(bencher: divan::Bencher) {
  bencher
    .counter(divan::counter::ItemsCount::new(1u32))
    .bench(|| SlhDsaSecretKey::from_bytes(&ALICE_SK));
}

#[divan::bench]
fn sign(bencher: divan::Bencher) {
  let sk = SlhDsaSecretKey::from_bytes(&ALICE_SK);
  bencher
    .counter(divan::counter::ItemsCount::new(1u32))
    .bench(|| sk.sign_message(MSG, SlhDsaCtxStr::default()));
}

#[divan::bench]
fn verify(bencher: divan::Bencher) {
  let sk = SlhDsaSecretKey::from_bytes(&ALICE_SK);
  let pk = sk.public_key();
  let sig = sk.sign_message(MSG, SlhDsaCtxStr::default());
  bencher
    .counter(divan::counter::ItemsCount::new(1u32))
    .bench(|| pk.verify_message(MSG, SlhDsaCtxStr::default(), &sig).unwrap());
}

#[divan::bench]
fn deser_public_key(bencher: divan::Bencher) {
  let bytes = SlhDsaSecretKey::from_bytes(&ALICE_SK).public_key().to_bytes();
  bencher
    .counter(divan::counter::ItemsCount::new(1u32))
    .bench(|| SlhDsaPublicKey::from_bytes(&bytes));
}

#[divan::bench]
fn deser_signature(bencher: divan::Bencher) {
  let bytes = SlhDsaSecretKey::from_bytes(&ALICE_SK)
    .sign_message(MSG, SlhDsaCtxStr::default())
    .to_bytes();
  bencher
    .counter(divan::counter::ItemsCount::new(1u32))
    .bench(|| SlhDsaSignature::from_bytes(&bytes));
}
