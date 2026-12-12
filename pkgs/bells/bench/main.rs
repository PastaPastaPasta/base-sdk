//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Benchmarks of each curve, from the base field to the scheme.

#![expect(clippy::unwrap_used, reason = "benchmark setup")]

use bells::__private::{final_exponentiation, hash_to_g1, miller_loop, BaseField, Element, Fp24, Fp4};
use bells::scheme::{PublicKey, SecretKey, Signature};
use bells::{Bls24Params, G1, G2};
use divan::{black_box, Bencher};
use ff::Field;
use group::Group;

/// An element of the base field that depends on `seed` alone.
fn fp<P: Bls24Params>(seed: u8) -> P::Fp {
  P::Fp::from_be_bytes_reduced(&[seed; 96])
}

/// A scalar of full width that depends on `seed` alone.
fn scalar<P: Bls24Params>(seed: u64) -> P::Fr {
  P::Fr::from(seed).invert().unwrap()
}

/// A secret key that depends on `seed` alone.
fn key<P: Bls24Params>(seed: usize) -> SecretKey<P> {
  SecretKey::key_gen(&[seed as u8; 32], None, b"").unwrap()
}

/// A pair of multiples of the generators of G1 and G2.
fn pair<P: Bls24Params>() -> (G1<P>, G2<P>) {
  (
    G1::base_point().times(&scalar::<P>(3)),
    G2::base_point().times(&scalar::<P>(5)),
  )
}

/// A Miller function, an element outside the cyclotomic subgroup.
fn miller_function<P: Bls24Params>() -> Fp24<P> {
  miller_loop(&[pair::<P>()])
}

fn fp_mul<P: Bls24Params>(bencher: Bencher) {
  let (a, b) = (fp::<P>(1), fp::<P>(2));
  bencher.bench(|| black_box(a) * black_box(b));
}

fn fp_square<P: Bls24Params>(bencher: Bencher) {
  let a = fp::<P>(1);
  bencher.bench(|| black_box(a).square());
}

/// A sum of `N` products of the base field, the step under the towers.
fn fp_sum_of_products<P: Bls24Params, const N: usize>(bencher: Bencher) {
  let pairs: [(P::Fp, P::Fp); N] =
    core::array::from_fn(|index| (fp::<P>(2 * index as u8 + 1), fp::<P>(2 * index as u8 + 2)));
  bencher.bench(|| P::Fp::sum_of_products(black_box(&pairs), &[]));
}

/// Coefficients of a Miller function, elements of `Fp4`.
fn fp4<P: Bls24Params>() -> [Fp4<P>; 6] {
  miller_function::<P>().coefficients()
}

fn fp4_mul<P: Bls24Params>(bencher: Bencher) {
  let a = fp4::<P>();
  bencher.bench(|| black_box(a[0]) * black_box(a[1]));
}

fn fp4_square<P: Bls24Params>(bencher: Bencher) {
  let a = fp4::<P>();
  bencher.bench(|| black_box(a[0]).square());
}

fn fp4_sum_of_two_products<P: Bls24Params>(bencher: Bencher) {
  let a = fp4::<P>();
  bencher.bench(|| Fp4::<P>::sum_of_two_products(black_box(a[0]), black_box(a[1]), black_box(a[2]), black_box(a[3])));
}

fn fp_invert<P: Bls24Params>(bencher: Bencher) {
  let a = fp::<P>(1);
  bencher.bench(|| black_box(a).invert());
}

fn fp_sqrt<P: Bls24Params>(bencher: Bencher) {
  let a = fp::<P>(1).square();
  bencher.bench(|| black_box(a).sqrt());
}

fn fp24_mul<P: Bls24Params>(bencher: Bencher) {
  let a = miller_function::<P>();
  let b = a.square();
  bencher.bench(|| black_box(a) * black_box(b));
}

fn fp24_square<P: Bls24Params>(bencher: Bencher) {
  let a = miller_function::<P>();
  bencher.bench(|| black_box(a).square());
}

fn fp24_cyclotomic_square<P: Bls24Params>(bencher: Bencher) {
  let a = final_exponentiation(miller_function::<P>());
  bencher.bench(|| black_box(a).cyclotomic_square());
}

fn g1_mul<P: Bls24Params>(bencher: Bencher) {
  let (point, k) = (pair::<P>().0, scalar::<P>(7));
  bencher.bench(|| black_box(point).times(black_box(&k)));
}

fn g2_mul<P: Bls24Params>(bencher: Bencher) {
  let (point, k) = (pair::<P>().1, scalar::<P>(7));
  bencher.bench(|| black_box(point).times(black_box(&k)));
}

fn g1_decode<P: Bls24Params>(bencher: Bencher) {
  let bytes = pair::<P>().0.encode();
  bencher.bench(|| G1::<P>::decode(black_box(&bytes)));
}

fn g2_decode<P: Bls24Params>(bencher: Bencher) {
  let bytes = pair::<P>().1.encode();
  bencher.bench(|| G2::<P>::decode(black_box(&bytes)));
}

fn hash<P: Bls24Params>(bencher: Bencher) {
  bencher.bench(|| hash_to_g1::<P>(black_box(b"bench"), P::SIG_DST));
}

fn miller<P: Bls24Params>(bencher: Bencher) {
  let pairs = [pair::<P>()];
  bencher.bench(|| miller_loop(black_box(&pairs)));
}

fn final_exp<P: Bls24Params>(bencher: Bencher) {
  let f = miller_function::<P>();
  bencher.bench(|| final_exponentiation(black_box(f)));
}

fn pairing<P: Bls24Params>(bencher: Bencher) {
  let pairs = [pair::<P>()];
  bencher.bench(|| final_exponentiation(miller_loop(black_box(&pairs))));
}

fn public_key<P: Bls24Params>(bencher: Bencher) {
  let sk = key::<P>(1);
  bencher.bench(|| black_box(&sk).public_key());
}

fn sign<P: Bls24Params>(bencher: Bencher) {
  let sk = key::<P>(1);
  bencher.bench(|| black_box(&sk).sign(black_box(b"bench")));
}

fn verify<P: Bls24Params>(bencher: Bencher) {
  let sk = key::<P>(1);
  let (pk, sig) = (sk.public_key(), sk.sign(b"bench"));
  bencher.bench(|| black_box(&pk).verify(black_box(b"bench"), black_box(&sig)));
}

/// AggregateVerify over `n` keys, each with its own message.
fn aggregate_verify<P: Bls24Params>(bencher: Bencher, n: usize) {
  let sks: Vec<SecretKey<P>> = (0..n).map(key).collect();
  let pks: Vec<PublicKey<P>> = sks.iter().map(SecretKey::public_key).collect();
  let pks: Vec<&PublicKey<P>> = pks.iter().collect();
  let messages: Vec<[u8; 8]> = (0..n as u64).map(u64::to_be_bytes).collect();
  let messages: Vec<&[u8]> = messages.iter().map(<[u8; 8]>::as_slice).collect();
  let sigs: Vec<Signature<P>> = sks.iter().zip(&messages).map(|(sk, m)| sk.sign(m)).collect();
  let sig = Signature::aggregate(&sigs.iter().collect::<Vec<_>>()).unwrap();
  bencher.bench(|| black_box(&sig).aggregate_verify(black_box(&messages), black_box(&pks)));
}

/// FastAggregateVerify over `n` keys of one message.
fn fast_aggregate_verify<P: Bls24Params>(bencher: Bencher, n: usize) {
  let sks: Vec<SecretKey<P>> = (0..n).map(key).collect();
  let pks: Vec<PublicKey<P>> = sks.iter().map(SecretKey::public_key).collect();
  let pks: Vec<&PublicKey<P>> = pks.iter().collect();
  let sigs: Vec<Signature<P>> = sks.iter().map(|sk| sk.sign(b"bench")).collect();
  let sig = Signature::aggregate(&sigs.iter().collect::<Vec<_>>()).unwrap();
  bencher.bench(|| black_box(&sig).fast_aggregate_verify(black_box(b"bench"), black_box(&pks)));
}

/// Recovery from `n` signature shares at ids of full width.
fn recover<P: Bls24Params>(bencher: Bencher, n: usize)
where
  G1<P>: Group<Scalar = P::Fr>,
{
  let point = hash_to_g1::<P>(b"bench", P::SIG_DST);
  let shares: Vec<(P::Fr, Signature<P>)> = (1..=n as u64)
    .map(|index| {
      let id = scalar::<P>(index + 1);
      let sig = point.times(&scalar::<P>(index + 0x100)).encode();
      (id, Signature::from_bytes(&sig).unwrap())
    })
    .collect();
  bencher.bench(|| Signature::recover(black_box(&shares)));
}

/// The key share of an id of full width from `n` coefficients.
fn derive_share<P: Bls24Params>(bencher: Bencher, n: usize)
where
  G2<P>: Group<Scalar = P::Fr>,
{
  let pks: Vec<PublicKey<P>> = (0..n).map(|seed| key(seed).public_key()).collect();
  let pks: Vec<&PublicKey<P>> = pks.iter().collect();
  let id = scalar::<P>(9);
  bencher.bench(|| PublicKey::derive_share(black_box(&pks), black_box(&id)));
}

/// Declares the benchmarks of the curve of `$params`.
macro_rules! curve {
  ($params:ty) => {
    curve!(@plain $params: fp_mul fp_square fp_invert fp_sqrt fp24_mul fp24_square fp24_cyclotomic_square);
    curve!(@plain $params: fp4_mul fp4_square fp4_sum_of_two_products);
    curve!(@plain $params: g1_mul g2_mul g1_decode g2_decode);
    curve!(@plain $params: hash miller final_exp pairing);
    curve!(@plain $params: public_key sign verify);
    curve!(@counted $params: [2, 4, 8] fp_sum_of_products);
    curve!(@sized $params: [1, 8, 64] aggregate_verify);
    curve!(@sized $params: [8, 64] fast_aggregate_verify recover derive_share);
  };
  (@plain $params:ty: $($name:ident)+) => {
    $(
      #[divan::bench]
      fn $name(bencher: divan::Bencher) {
        super::$name::<$params>(bencher);
      }
    )+
  };
  (@counted $params:ty: $consts:tt $($name:ident)+) => {
    $(
      #[divan::bench(consts = $consts)]
      fn $name<const N: usize>(bencher: divan::Bencher) {
        super::$name::<$params, N>(bencher);
      }
    )+
  };
  (@sized $params:ty: $args:tt $($name:ident)+) => {
    $(
      #[divan::bench(args = $args)]
      fn $name(bencher: divan::Bencher, n: usize) {
        super::$name::<$params>(bencher, n);
      }
    )+
  };
}

#[cfg(feature = "p509")]
mod p509 {
  curve!(bells::p509::Params);
}

fn main() {
  divan::main();
}
