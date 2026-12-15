//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Decoding of compressed points.

use crate::field::prime;
use crate::repr;

use bells::__private::SignedField;
use bells::{Bls24Params, Error, G1, G2};
use group::{Group, GroupEncoding};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

/// The metadata bit of the compressed form.
const C_BIT: u8 = 0x80;

/// The metadata bit of the point at infinity.
const I_BIT: u8 = 0x40;

/// The metadata bit of the larger ordinate.
const S_BIT: u8 = 0x20;

/// Decoding takes only what encodes back to its bytes and lies in the group
/// of order `r`, `GroupEncoding` decodes as [`bells::Point::decode`] does,
/// and a decoded point keeps the group laws through the `group` traits.
pub fn decode<P: Bls24Params>(data: &[u8])
where
  G1<P>: Group<Scalar = P::Fr>,
  G2<P>: Group<Scalar = P::Fr>,
{
  let p = prime(P::SEED).to_be_bytes();
  let modulus = &p.as_ref()[p.as_ref().len() - P::Fp::BYTES..];
  if let Some(bytes) = repr::<P::G1Repr>(data) {
    assert_decode::<G1<P>>(&bytes, G1::<P>::decode, G1::<P>::encode, modulus);
  }
  if let Some(bytes) = repr::<P::G2Repr>(data) {
    assert_decode::<G2<P>>(&bytes, G2::<P>::decode, G2::<P>::encode, modulus);
  }
  // Mutation rarely lands on a point of the group, so the input also picks
  // a multiple of each generator for the group laws to run on.
  let scalar = data.iter().fold(P::Fr::from(0), |sum, byte| {
    sum * P::Fr::from(256) + P::Fr::from(u64::from(*byte))
  });
  let multiple = G1::<P>::generator() * scalar;
  assert_eq!(G1::<P>::decode(&multiple.encode()), Ok(multiple), "a multiple in G1");
  assert_decode::<G1<P>>(&multiple.encode(), G1::<P>::decode, G1::<P>::encode, modulus);
  let multiple = G2::<P>::generator() * scalar;
  assert_eq!(G2::<P>::decode(&multiple.encode()), Ok(multiple), "a multiple in G2");
  assert_decode::<G2<P>>(&multiple.encode(), G2::<P>::decode, G2::<P>::encode, modulus);
}

/// Asserts `decode` of `bytes` refuses them as their metadata bits and their
/// coordinates below `modulus` require, and that a point it takes lies in the
/// group, encodes back to `bytes` by `encode`, and keeps the group laws.
fn assert_decode<G>(
  bytes: &G::Repr,
  decode: fn(&G::Repr) -> Result<G, Error>,
  encode: fn(&G) -> G::Repr,
  modulus: &[u8],
) where
  G: Group + GroupEncoding + ConditionallySelectable + ConstantTimeEq,
  G::Repr: PartialEq + core::fmt::Debug,
{
  let decoded = decode(bytes);
  match settled::<G>(bytes.as_ref(), modulus) {
    Some(expected) => assert_eq!(decoded, expected, "the metadata bits and coordinates"),
    None => assert!(
      matches!(decoded, Ok(_) | Err(Error::NotOnCurve | Error::NotInSubgroup)),
      "a refusal of the curve or group, {decoded:?}"
    ),
  }
  let through_group = Option::<G>::from(G::from_bytes(bytes));
  assert_eq!(through_group, decoded.ok(), "the decoders disagree");
  let unchecked = Option::<G>::from(G::from_bytes_unchecked(bytes));
  assert_eq!(unchecked, through_group, "the unchecked decoder checks");
  if let Ok(point) = decoded {
    assert_eq!(point * -G::Scalar::from(1) + point, G::identity(), "a point of order r");
    assert_eq!(&encode(&point), bytes, "a decoded point encodes back");
    assert_eq!(&point.to_bytes(), bytes, "GroupEncoding encodes as encode does");
    if !bool::from(point.is_identity()) {
      let mut flipped = *bytes;
      if let Some(first) = flipped.as_mut().first_mut() {
        *first ^= S_BIT;
      }
      assert_eq!(decode(&flipped), Ok(-point), "the negative by its sign bit");
    }
    assert_group(point);
  }
}

/// Returns the outcome of decoding `bytes` that their metadata bits and the
/// bound of each coordinate by `modulus` settle, none when it rests on the
/// curve and the group.
fn settled<G: Group>(bytes: &[u8], modulus: &[u8]) -> Option<Result<G, Error>> {
  let (&first, rest) = bytes.split_first()?;
  let (compressed, infinity, larger) = (first & C_BIT != 0, first & I_BIT != 0, first & S_BIT != 0);
  if larger && (infinity || !compressed) {
    return Some(Err(Error::InvalidMetadata));
  }
  if !compressed {
    return Some(Err(Error::NotCompressed));
  }
  if !infinity {
    let mut body = bytes.to_vec();
    if let Some(first) = body.first_mut() {
      *first &= !(C_BIT | S_BIT);
    }
    let below = body.chunks(modulus.len()).all(|coordinate| coordinate < modulus);
    return (!below).then_some(Err(Error::CoordinateNotBelowModulus));
  }
  let zero = first & !(C_BIT | I_BIT) == 0 && rest.iter().all(|byte| *byte == 0);
  Some(if zero {
    Ok(G::identity())
  } else {
    Err(Error::InfinityNotZero)
  })
}

/// Asserts the `group` traits agree with addition and negation on `point`
/// and the generator.
fn assert_group<G>(point: G)
where
  G: Group + ConditionallySelectable + ConstantTimeEq,
{
  let generator = G::generator();
  let mut tripled = point;
  tripled *= G::Scalar::from(3);
  assert_eq!(tripled, point.double() + point, "three times a point");
  assert_eq!(point - generator + generator, point, "a difference");
  assert_eq!(
    [point, generator].iter().sum::<G>(),
    point + generator,
    "a sum of references"
  );
  assert_eq!(bool::from(point.is_identity()), point == G::identity(), "the identity");
  assert_eq!(bool::from(point.ct_eq(&generator)), point == generator, "equality");
  for (choice, chosen) in [(0, point), (1, generator)] {
    let selected = G::conditional_select(&point, &generator, Choice::from(choice));
    assert_eq!(selected, chosen, "a selection");
  }
}
