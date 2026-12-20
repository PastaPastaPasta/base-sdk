//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Benchmarks for the `mlkem` (ML-KEM-768) feature

use crate::common::mlkem::ALICE_DK;

use dash_pkc::mlkem::{MlKemDecapKey, MlKemEncapKey};
use getrandom::SysRng;
use rand_core::UnwrapErr;

fn test_key() -> MlKemDecapKey {
  MlKemDecapKey::from_bytes(&ALICE_DK)
}

#[divan::bench]
fn keygen(bencher: divan::Bencher) {
  bencher
    .counter(divan::counter::ItemsCount::new(1u32))
    .bench(|| MlKemDecapKey::from_bytes(&ALICE_DK));
}

#[divan::bench]
fn encapsulate(bencher: divan::Bencher) {
  let ek = test_key().encap_key();
  let mut rng = UnwrapErr(SysRng);
  bencher
    .counter(divan::counter::ItemsCount::new(1u32))
    .bench_local(|| ek.encapsulate(&mut rng));
}

#[divan::bench]
fn decapsulate(bencher: divan::Bencher) {
  let dk = test_key();
  let (_, capsule) = dk.encap_key().encapsulate(&mut UnwrapErr(SysRng));
  bencher
    .counter(divan::counter::ItemsCount::new(1u32))
    .bench(|| dk.decapsulate(&capsule));
}

#[divan::bench]
fn deser_encap_key(bencher: divan::Bencher) {
  let bytes = test_key().encap_key().to_bytes();
  bencher
    .counter(divan::counter::ItemsCount::new(1u32))
    .bench(|| MlKemEncapKey::from_bytes(&bytes).unwrap());
}
