//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#![cfg_attr(
  any(
    feature = "bls",
    feature = "bls24",
    feature = "ecdsa",
    feature = "eddsa",
    feature = "mldsa",
    feature = "mlkem",
    feature = "slhdsa"
  ),
  expect(clippy::unwrap_used, reason = "benchmarks rely on trusted test vectors")
)]

extern crate alloc;

/// Drops the test fixtures that reach crate internals.
#[cfg(any(
  feature = "bls",
  feature = "bls24",
  feature = "ecdsa",
  feature = "eddsa",
  feature = "mldsa",
  feature = "mlkem",
  feature = "slhdsa"
))]
macro_rules! lib_only {
  ($($item:item)*) => {};
}

#[cfg(feature = "bls")]
mod bls12;
#[cfg(feature = "bls24")]
mod bls24;
#[cfg(any(
  feature = "bls",
  feature = "bls24",
  feature = "ecdsa",
  feature = "eddsa",
  feature = "mldsa",
  feature = "mlkem",
  feature = "slhdsa"
))]
#[path = "../src/tests.rs"]
mod common;
#[cfg(feature = "ecdsa")]
mod ecdsa;
#[cfg(feature = "eddsa")]
mod eddsa;
#[cfg(feature = "hke")]
mod hke;
#[cfg(feature = "mldsa")]
mod mldsa;
#[cfg(feature = "mlkem")]
mod mlkem;
#[cfg(feature = "slhdsa")]
mod slhdsa;

fn main() {
  divan::main();
}
