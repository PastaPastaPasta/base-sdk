//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Hashing to G1.

use crate::curve::Projective;
use crate::field::Element;
use crate::group::{G1Curve, Point, G1};
use crate::params::{BaseField, Bls24Params, Svdw};
use crate::prelude::*;

use digest::typenum::Unsigned;
use digest::{block_api::BlockSizeUser, Digest, OutputSizeUser};
use subtle::{ConditionallySelectable, ConstantTimeEq};

/// `expand_message_xmd` of `message` under `dst`. A `dst` over 255 bytes is
/// reduced first. `len` is at most 255 digests and at most 65535 bytes.
///
/// # References
///
/// - Section 5.3.1, "expand_message_xmd", RFC 9380 <https://datatracker.ietf.org/doc/rfc9380>
///
///   > 2.  ABORT if ell > 255 or len_in_bytes > 65535 or len(DST) > 255
///
/// - Section 5.3.3, "Using DSTs Longer than 255 Bytes", RFC 9380 <https://datatracker.ietf.org/doc/rfc9380>
pub(crate) fn expand_message_xmd<D: Digest + BlockSizeUser>(message: &[u8], dst: &[u8], len: usize) -> Vec<u8> {
  let digest_len = <D as Digest>::output_size();
  let block_len = <D as BlockSizeUser>::block_size();
  let reduced;
  let dst = match dst.len() {
    0..=255 => dst,
    _ => {
      reduced = D::new().chain_update(b"H2C-OVERSIZE-DST-").chain_update(dst).finalize();
      &reduced[..]
    }
  };
  let dst_len = [dst.len() as u8];

  let b0 = D::new()
    .chain_update(vec![0u8; block_len])
    .chain_update(message)
    .chain_update((len as u16).to_be_bytes())
    .chain_update([0])
    .chain_update(dst)
    .chain_update(dst_len)
    .finalize();

  let mut uniform = Vec::with_capacity(len);
  let mut previous = vec![0u8; digest_len];
  for index in 1..=len.div_ceil(digest_len) {
    let mixed: Vec<u8> = b0.iter().zip(&previous).map(|(a, b)| a ^ b).collect();
    let block = D::new()
      .chain_update(mixed)
      .chain_update([index as u8])
      .chain_update(dst)
      .chain_update(dst_len)
      .finalize();
    previous.copy_from_slice(&block);
    uniform.extend_from_slice(&block);
  }
  uniform.truncate(len);
  uniform
}

/// `hash_to_field` for two elements. Each is `L` bytes of
/// `expand_message_xmd` read big-endian modulo `p`.
///
/// # References
///
/// - Section 5.2, "hash_to_field Implementation", RFC 9380 <https://datatracker.ietf.org/doc/rfc9380>
pub(crate) fn hash_to_field<P: Bls24Params>(message: &[u8], dst: &[u8]) -> [P::Fp; 2] {
  let len = const {
    let len = (<P::Fp as BaseField>::BITS + P::SECURITY_BITS).div_ceil(8);
    // `expand_message_xmd` gives at most 255 digests and 65535 bytes.
    assert!(2 * len <= 255 * <P::ExpandHash as OutputSizeUser>::OutputSize::USIZE && 2 * len <= 65535);
    len
  };
  let uniform = expand_message_xmd::<P::ExpandHash>(message, dst, 2 * len);
  let (first, second) = uniform.split_at(len);
  [first, second].map(P::Fp::from_be_bytes_reduced)
}

/// `map_to_curve_svdw` for `A = 0`. The map runs in constant time and its
/// point may lie outside G1.
///
/// # References
///
/// - Appendix F.1, "Shallue-van de Woestijne Method", RFC 9380 <https://datatracker.ietf.org/doc/rfc9380>
pub(crate) fn map_to_curve<P: Bls24Params>(u: P::Fp) -> Projective<G1Curve<P>> {
  let Svdw { z, c1, c2, c3, c4 } = P::Fp::SVDW;
  let g = |x: P::Fp| x.square() * x + P::Fp::B;

  let tv1 = u.square() * c1;
  let tv2 = P::Fp::ONE + tv1;
  let tv1 = P::Fp::ONE - tv1;
  let tv3 = (tv1 * tv2).invert().unwrap_or(P::Fp::ZERO);
  let tv4 = u * tv1 * tv3 * c3;
  let x1 = c2 - tv4;
  let e1 = g(x1).sqrt().is_some();
  let x2 = c2 + tv4;
  let e2 = g(x2).sqrt().is_some() & !e1;
  let x3 = (tv2.square() * tv3).square() * c4 + z;
  let x = P::Fp::conditional_select(&x3, &x1, e1);
  let x = P::Fp::conditional_select(&x, &x2, e2);
  let y = g(x).sqrt().unwrap_or(P::Fp::ZERO);
  let y = P::Fp::conditional_select(&-y, &y, u.is_odd().ct_eq(&y.is_odd()));
  Projective::from_affine(x, y)
}

/// `hash_to_curve` into G1.
///
/// # References
///
/// - Section 3, "Encoding Byte Strings to Elliptic Curves", RFC 9380 <https://datatracker.ietf.org/doc/rfc9380>
pub(crate) fn hash_to_g1<P: Bls24Params>(message: &[u8], dst: &[u8]) -> G1<P> {
  let [u0, u1] = hash_to_field::<P>(message, dst);
  // The two points lie on the whole curve, where their difference can have
  // order 2. The message is public.
  let sum = map_to_curve::<P>(u0).add_vartime(&map_to_curve::<P>(u1));
  Point(G1Curve::<P>::clear_cofactor(&sum))
}

#[cfg(all(test, feature = "p509"))]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::curve::CurveSpec;
  use crate::tests::{per_curve, sample_fp};

  use dash_dev::{vec_from_hex, Corpus};
  use rstest::rstest;
  use serde::Deserialize;

  #[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
  struct XmdVector {
    msg: String,
    len: usize,
    out: String,
  }

  #[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
  struct XmdSuite {
    dst: String,
    vectors: Vec<XmdVector>,
  }

  fn check_xmd<D: Digest + BlockSizeUser>(section: &str) {
    let suite: XmdSuite = Corpus::open(env!("CARGO_MANIFEST_DIR"), "rfc9380_xmd").value(section);
    for v in &suite.vectors {
      let out = expand_message_xmd::<D>(v.msg.as_bytes(), suite.dst.as_bytes(), v.len);
      assert_eq!(out, vec_from_hex(&v.out), "{v:?}");
    }
  }

  /// `expand_message_xmd` against appendices K.1, K.2 and K.3.
  #[rstest]
  fn rfc9380_xmd() {
    check_xmd::<sha2::Sha256>("sha256");
    check_xmd::<sha2::Sha256>("sha256_long_dst");
    check_xmd::<sha2::Sha512>("sha512");
  }

  /// The map lands on the curve with the parity of `u`, the inputs where
  /// `inv0` sees zero included.
  fn assert_svdw<P: Bls24Params>() {
    let c1 = P::Fp::SVDW.c1;
    let exceptional = [c1, -c1]
      .into_iter()
      .filter_map(|c| Option::from(c.invert().and_then(|inverse| inverse.sqrt())));
    let edges = [P::Fp::ZERO, P::Fp::ONE, -P::Fp::ONE].into_iter().chain(exceptional);
    for u in sample_fp::<P>(16).into_iter().chain(edges) {
      let point = map_to_curve::<P>(u);
      assert!(bool::from(point.is_on_curve()), "{u:?}");
      let y = point.affine().unwrap().y;
      assert_eq!(bool::from(y.is_odd()), bool::from(u.is_odd()), "{u:?}");
    }
  }

  per_curve!(svdw, assert_svdw);

  /// `hash_to_curve` gives points of G1 that depend on the message and the
  /// domain separation tag.
  fn assert_hash_to_curve<P: Bls24Params>() {
    let point = hash_to_g1::<P>(b"abc", P::SIG_DST).0;
    assert!(!bool::from(point.is_identity()));
    assert!(G1Curve::<P>::is_torsion_free(&point));
    assert_ne!(hash_to_g1::<P>(b"abd", P::SIG_DST).0, point);
    assert_ne!(hash_to_g1::<P>(b"abc", P::POP_DST).0, point);
  }

  per_curve!(hash_to_curve, assert_hash_to_curve);

  /// A point of the map and its sum with `(-1, 0)`, of order 2 on BLS24-509,
  /// differ by that point. `add` loses their sum, and `add_vartime` keeps it
  /// in the group after clearing.
  #[rstest]
  fn sum_across_order_two() {
    use crate::p509::{Fp, Params};

    let order_two = Projective::<G1Curve<Params>>::from_affine(-Fp::ONE, Fp::ZERO);
    let q0 = map_to_curve::<Params>(Fp::ONE);
    let q1 = q0.add(&order_two);
    let sum = q0.add_vartime(&q1);
    assert!(bool::from(q0.add(&q1).is_identity()));
    assert_eq!(sum, q0.double().add(&order_two));
    let clear = G1Curve::<Params>::clear_cofactor;
    assert!(!bool::from(clear(&sum).is_identity()));
    assert_eq!(clear(&sum), clear(&q0).add(&clear(&q1)));
    assert_eq!(order_two.add_vartime(&Projective::IDENTITY), order_two);
    assert_eq!(Projective::IDENTITY.add_vartime(&order_two), order_two);
    assert!(bool::from(order_two.add_vartime(&order_two).is_identity()));
  }
}
