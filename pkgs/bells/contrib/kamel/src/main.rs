//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! The corpus program of BLS24-477 and BLS24-509 over kamel78's pairings.

use pairings::curves::g1::G1Element;
use pairings::curves::g2::G2Element;
use pairings::curves::gt::GTElement;
use pairings::fields::prime_fields::FieldElement;
use pairings::tools::arithmetic_interface::ArithmeticOperations;
use pairings::{BLS24Curves, Pairings, PairingsEngine, BLS24};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// The constants of `gen_bls24_curve.py` that the library holds as well.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
struct Curve {
  bits: u32,
  seed: i128,
  p: String,
  r: String,
  b: u64,
  h_eff: u128,
  twist: char,
  twist_b: Vec<String>,
  g1: [String; 2],
  g2: [Vec<String>; 2],
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
struct Scalar {
  comment: String,
  k: String,
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
struct Pair {
  comment: String,
  a: String,
  b: String,
}

/// The inputs of `gen_bls24_curve.py` that the library has an answer to.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
struct Inputs {
  mul: Vec<Scalar>,
  pairing: Vec<Pair>,
}

/// `k` times the generators, as affine coordinates over the tower of
/// kamel78. The point at infinity has none.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize)]
struct Multiple {
  comment: String,
  k: String,
  g1: Option<Vec<String>>,
  g2: Option<[Vec<String>; 2]>,
}

/// The trace over the base field of `e([a] g1, [b] g2)`.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize)]
struct Pairing {
  comment: String,
  a: String,
  b: String,
  trace: String,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize)]
struct Corpus {
  mul: Vec<Multiple>,
  pairing: Vec<Pairing>,
}

/// Reads JSON whose comments fill lines of their own.
fn read<T: DeserializeOwned>(path: &str) -> Result<T, Box<dyn std::error::Error>> {
  let text = std::fs::read_to_string(path)?;
  let is_json = |line: &&str| !line.trim_start().starts_with("//");
  Ok(serde_json::from_str(&text.lines().filter(is_json).collect::<String>())?)
}

fn hex(bytes: &[u8]) -> String {
  bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn coefficients<const N: usize>(values: &[FieldElement<N>]) -> Vec<String> {
  values.iter().map(|c| hex(&c.to_i2osp_bytearray())).collect()
}

/// Returns what kamel78 computes from the inputs, once its own parameters are
/// those of `curve`.
fn corpus<const R: usize, const N: usize, const C1: usize, const S: usize, const C2: usize>(
  engine: &Pairings<R, N, C1, S, C2>,
  curve: &Curve,
  inputs: &Inputs,
) -> Corpus {
  let fp = engine.g1.base_field;
  let (g1, g2) = (engine.g1.default_generator(), engine.g2.default_generator());
  let affine1 = |point: &G1Element<R, N, C1>| coefficients(&[point.point.x, point.point.y]);
  let affine2 = |point: &G2Element<S, R, N, C2>| {
    [
      coefficients(point.point.x.content()),
      coefficients(point.point.y.content()),
    ]
  };
  let digits = |number: &str| number.trim_start_matches('0').to_owned();

  assert_eq!(format!("{:x}", fp.modulo_as_bigint), digits(&curve.p), "p differs");
  assert_eq!(
    format!("{:x}", engine.fr.modulo_as_bigint),
    digits(&curve.r),
    "r differs"
  );
  assert_eq!(engine.g2.consts.u, curve.seed, "the seed differs");
  assert_eq!(engine.g1.consts.h1, curve.h_eff, "h_eff differs");
  assert!(engine.g1.consts.b.equal(&fp.from_u64(curve.b)), "b differs");
  assert_eq!(engine.g2.consts.twist_type, curve.twist, "the twist differs");
  assert_eq!(coefficients(engine.g2.consts.b.content()), curve.twist_b, "b' differs");
  assert_eq!(affine1(&g1), curve.g1, "the generator of G1 differs");
  assert_eq!(affine2(&g2), curve.g2, "the generator of G2 differs");

  // The sum of the 24 conjugates, which no choice of tower changes.
  let trace = |e: &GTElement<_, _>| {
    let mut sum = fp.zero();
    let mut conjugate = e.clone();
    for _ in 0..24 {
      sum = sum + conjugate.content()[0];
      conjugate = conjugate.frobinus(1);
    }
    hex(&sum.to_i2osp_bytearray())
  };

  let mul = inputs
    .mul
    .iter()
    .map(|input| {
      let scalar = engine.fr.from_hex_str(&input.k);
      // The plain multiplication, as the recoding of the faster one panics at
      // `r - 1` on BLS24-477.
      let (p1, p2) = (g1.multiply(&scalar), g2.multiply(&scalar));
      Multiple {
        comment: input.comment.clone(),
        k: input.k.clone(),
        g1: (!p1.point.is_infinit()).then(|| affine1(&p1.to_affine())),
        g2: (!p2.point.is_infinit()).then(|| affine2(&p2.to_affine())),
      }
    })
    .collect();
  let pairing = inputs
    .pairing
    .iter()
    .map(|input| {
      let (a, b) = (engine.fr.from_hex_str(&input.a), engine.fr.from_hex_str(&input.b));
      Pairing {
        comment: input.comment.clone(),
        a: input.a.clone(),
        b: input.b.clone(),
        trace: trace(&engine.paire(&g1.multiply(&a), &g2.multiply(&b))),
      }
    })
    .collect();
  Corpus { mul, pairing }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
  let paths: Vec<String> = std::env::args().skip(1).collect();
  let [curve, inputs] = paths.as_slice() else {
    eprintln!("usage: bells-corpus-kamel <curve.json5> <inputs.json5>");
    std::process::exit(2);
  };
  let (curve, inputs): (Curve, Inputs) = (read(curve)?, read(inputs)?);
  let corpus = match curve.bits {
    477 => corpus(BLS24::_477(), &curve, &inputs),
    509 => corpus(BLS24::_509(), &curve, &inputs),
    bits => return Err(format!("kamel78 has no BLS24-{bits}").into()),
  };
  println!("{}", serde_json::to_string_pretty(&corpus)?);
  Ok(())
}
