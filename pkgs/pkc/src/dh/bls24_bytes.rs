//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! BLS24-509 Diffie-Hellman byte bags.

use crate::bls24::{Bls24Error, Bls24PkBytes, BLS24_PK_LEN};
use crate::prelude::*;

#[cfg(feature = "codec")]
use bitcoin_hashes::sha256d::Hash as Sha256d;
use cfg_if::cfg_if;
#[cfg(feature = "codec")]
use dash_num::Hash256;
#[cfg(feature = "codec")]
use dash_types::codec::{read_bytes, BaseCodec, DecodeError, EncodeBuf};
use dash_types::make_sbytes;
#[cfg(feature = "codec")]
use dash_types::type_id::TypeId;
#[cfg(feature = "codec")]
use dash_types::{impl_type, CompactSize, Numeric, MAX_SER_SIZE};
#[cfg(feature = "codec")]
use dash_types::{Checkable, Hashable};

use core::fmt;

/// Raw shared secret length (G2 compressed).
pub const BLS24_SHARED_LEN: usize = 256;

/// Byte length of the tag closing each ciphertext.
pub const BLS24_TAG_LEN: usize = 16;

/// Largest recipient count, and so the largest recipient index plus one.
pub const BLS24_MAX_MULTI_RECIPIENTS: usize = 2048;

/// Largest encoded envelope in bytes, its ephemeral key, length prefixes and
/// tags included.
pub const BLS24_MAX_ENVELOPE_LEN: usize = 0x0200_0000;

// A length prefix past `MAX_SER_SIZE` does not decode.
#[cfg(feature = "codec")]
const _: () = assert!(BLS24_MAX_ENVELOPE_LEN <= MAX_SER_SIZE);

/// Byte length of the CompactSize prefix of `len`.
const fn prefix_len(len: usize) -> usize {
  match len {
    0..=0xfc => 1,
    0xfd..=0xffff => 3,
    0x1_0000..=0xffff_ffff => 5,
    _ => 9,
  }
}

/// Bounds a single-recipient envelope by its encoded length.
///
/// # Errors
///
/// Returns `EnvelopeTooLarge` past [`BLS24_MAX_ENVELOPE_LEN`].
pub(super) fn check_envelope(ciphertext_len: usize) -> Result<(), Bls24Error> {
  let len = BLS24_PK_LEN
    .saturating_add(prefix_len(ciphertext_len))
    .saturating_add(ciphertext_len);
  if len > BLS24_MAX_ENVELOPE_LEN {
    return Err(Bls24Error::EnvelopeTooLarge);
  }
  Ok(())
}

/// Bounds a multi-recipient envelope by its recipient count and encoded
/// length.
///
/// # Errors
///
/// Returns `IndexTooLarge` past [`BLS24_MAX_MULTI_RECIPIENTS`] ciphertexts,
/// and `EnvelopeTooLarge` past [`BLS24_MAX_ENVELOPE_LEN`].
pub(super) fn check_multi_envelope(ciphertext_lens: impl ExactSizeIterator<Item = usize>) -> Result<(), Bls24Error> {
  let count = ciphertext_lens.len();
  if count > BLS24_MAX_MULTI_RECIPIENTS {
    return Err(Bls24Error::IndexTooLarge);
  }
  let len = ciphertext_lens.fold(BLS24_PK_LEN + prefix_len(count), |sum, len| {
    sum.saturating_add(prefix_len(len)).saturating_add(len)
  });
  if len > BLS24_MAX_ENVELOPE_LEN {
    return Err(Bls24Error::EnvelopeTooLarge);
  }
  Ok(())
}

/// Decodes a field length within what is left of [`BLS24_MAX_ENVELOPE_LEN`]
/// for an envelope that began when `data` held `start` bytes.
///
/// # Errors
///
/// Returns `CompactSizeExceedsLimit` past the bound, and the errors of
/// [`CompactSize::decode`].
#[cfg(feature = "codec")]
fn decode_field_len(data: &mut &[u8], start: usize) -> Result<usize, DecodeError> {
  // The streaming decoder holds no byte past the bound, so a prefix is sized
  // from its first byte only within the bound, and refused unread when it
  // would end past it.
  let at = start - data.len();
  if at >= BLS24_MAX_ENVELOPE_LEN {
    return Err(past_bound(at + 1));
  }
  let width = match data.first() {
    Some(0xfd) => 3,
    Some(0xfe) => 5,
    Some(0xff) => 9,
    _ => 1,
  };
  let prefix_end = at + width;
  if prefix_end > BLS24_MAX_ENVELOPE_LEN {
    return Err(past_bound(prefix_end));
  }
  let len = CompactSize::decode(data)?.into_len(BLS24_MAX_ENVELOPE_LEN)?;
  let least = prefix_end + len;
  if least > BLS24_MAX_ENVELOPE_LEN {
    return Err(past_bound(least));
  }
  Ok(len)
}

/// The decoding error of an envelope at least `len` bytes long.
#[cfg(feature = "codec")]
fn past_bound(len: usize) -> DecodeError {
  DecodeError::CompactSizeExceedsLimit {
    limit: BLS24_MAX_ENVELOPE_LEN,
    value: u64::try_from(len).unwrap_or(u64::MAX),
  }
}

make_sbytes! {
  /// A Diffie-Hellman shared key, `sk * peer_pk`.
  Bls24Shared, BLS24_SHARED_LEN, nocodec
}

/// An envelope of AES-256-GCM ciphertext under an ephemeral key.
#[derive(Clone, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "codec", derive(TypeId))]
pub struct Bls24EsEnvelopeBytes {
  pub(super) ephemeral_pk: Bls24PkBytes,
  pub(super) ciphertext: Vec<u8>,
}

#[cfg(feature = "codec")]
impl BaseCodec for Bls24EsEnvelopeBytes {
  fn decode(data: &mut &[u8]) -> Result<Self, DecodeError> {
    let start = data.len();
    let ephemeral_pk = Bls24PkBytes::decode(data)?;
    let len = decode_field_len(data, start)?;
    Ok(Self {
      ephemeral_pk,
      ciphertext: read_bytes(data, len)?.to_vec(),
    })
  }

  fn encode(&self, buf: &mut impl EncodeBuf) {
    self.ephemeral_pk.encode(buf);
    CompactSize::from(self.ciphertext.len()).encode(buf);
    buf.extend_from_slice(&self.ciphertext); // nosemgrep: codec-no-raw-extend
  }
}

#[cfg(feature = "codec")]
impl_type!(Bls24EsEnvelopeBytes, BLS24_MAX_ENVELOPE_LEN);

#[cfg(feature = "codec")]
impl Checkable for Bls24EsEnvelopeBytes {
  type Error = Bls24Error;

  fn check(&self) -> Option<Bls24Error> {
    if self.ephemeral_pk.is_null() {
      return Some(Bls24Error::InvalidPublicKey);
    }
    if self.ciphertext.len() < BLS24_TAG_LEN {
      return Some(Bls24Error::InvalidCiphertextLength);
    }
    None
  }
}

#[cfg(feature = "codec")]
impl Hashable for Bls24EsEnvelopeBytes {
  type Hash = Hash256;

  fn hash(&self) -> Self::Hash {
    Hash256::from_lendian(Sha256d::hash(&self.to_bytes()).to_byte_array())
  }
}

impl Bls24EsEnvelopeBytes {
  /// Constructs from raw components.
  ///
  /// # Errors
  ///
  /// Returns `EnvelopeTooLarge` when the envelope would encode to more than
  /// [`BLS24_MAX_ENVELOPE_LEN`] bytes.
  pub fn new(ephemeral_pk: Bls24PkBytes, ciphertext: Vec<u8>) -> Result<Self, Bls24Error> {
    check_envelope(ciphertext.len())?;
    Ok(Self {
      ephemeral_pk,
      ciphertext,
    })
  }

  /// Borrows the ciphertext.
  pub fn ciphertext(&self) -> &[u8] {
    &self.ciphertext
  }

  /// The ephemeral public key the sender encrypted under.
  pub fn ephemeral_pk(&self) -> &Bls24PkBytes {
    &self.ephemeral_pk
  }
}

#[cfg(feature = "codec")]
impl Bls24EsEnvelopeBytes {
  /// The full wire image.
  pub fn to_bytes(&self) -> Vec<u8> {
    let mut buf = Vec::new();
    self.encode(&mut buf);
    buf
  }
}

impl fmt::Debug for Bls24EsEnvelopeBytes {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Bls24EsEnvelopeBytes")
      .field("ephemeral_pk", &self.ephemeral_pk)
      .field("ciphertext_len", &self.ciphertext.len())
      .finish()
  }
}

/// One ciphertext per recipient under an ephemeral key.
#[derive(Clone, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "codec", derive(TypeId))]
pub struct Bls24EsMultiEnvelopeBytes {
  pub(super) ephemeral_pk: Bls24PkBytes,
  pub(super) ciphertexts: Vec<Vec<u8>>,
}

#[cfg(feature = "codec")]
impl BaseCodec for Bls24EsMultiEnvelopeBytes {
  fn decode(data: &mut &[u8]) -> Result<Self, DecodeError> {
    let start = data.len();
    let ephemeral_pk = Bls24PkBytes::decode(data)?;

    // Each element is a `Vec` far wider than the length prefix that admitted it
    // so capacity is grown against content, not reserved.
    let count = CompactSize::decode_len(data, BLS24_MAX_MULTI_RECIPIENTS)?;
    let mut ciphertexts = Vec::new();
    for _ in 0..count {
      let len = decode_field_len(data, start)?;
      ciphertexts.push(read_bytes(data, len)?.to_vec());
    }

    Ok(Self {
      ephemeral_pk,
      ciphertexts,
    })
  }

  fn encode(&self, buf: &mut impl EncodeBuf) {
    self.ephemeral_pk.encode(buf);
    CompactSize::from(self.ciphertexts.len()).encode(buf);
    for ciphertext in &self.ciphertexts {
      CompactSize::from(ciphertext.len()).encode(buf);
      buf.extend_from_slice(ciphertext); // nosemgrep: codec-no-raw-extend
    }
  }
}

#[cfg(feature = "codec")]
impl_type!(Bls24EsMultiEnvelopeBytes, BLS24_MAX_ENVELOPE_LEN);

#[cfg(feature = "codec")]
impl Hashable for Bls24EsMultiEnvelopeBytes {
  type Hash = Hash256;

  fn hash(&self) -> Self::Hash {
    Hash256::from_lendian(Sha256d::hash(&self.to_bytes()).to_byte_array())
  }
}

impl Bls24EsMultiEnvelopeBytes {
  /// Constructs from raw components.
  ///
  /// # Errors
  ///
  /// Returns `IndexTooLarge` when there are more ciphertexts than
  /// [`BLS24_MAX_MULTI_RECIPIENTS`], and `EnvelopeTooLarge` when the envelope
  /// would encode to more than [`BLS24_MAX_ENVELOPE_LEN`] bytes.
  pub fn new(ephemeral_pk: Bls24PkBytes, ciphertexts: Vec<Vec<u8>>) -> Result<Self, Bls24Error> {
    check_multi_envelope(ciphertexts.iter().map(Vec::len))?;
    Ok(Self {
      ephemeral_pk,
      ciphertexts,
    })
  }

  /// Borrows the per-recipient ciphertexts.
  pub fn ciphertexts(&self) -> &[Vec<u8>] {
    &self.ciphertexts
  }

  /// The ephemeral public key the sender encrypted under.
  pub fn ephemeral_pk(&self) -> &Bls24PkBytes {
    &self.ephemeral_pk
  }
}

#[cfg(feature = "codec")]
impl Bls24EsMultiEnvelopeBytes {
  /// The full wire image.
  pub fn to_bytes(&self) -> Vec<u8> {
    let mut buf = Vec::new();
    self.encode(&mut buf);
    buf
  }
}

impl fmt::Debug for Bls24EsMultiEnvelopeBytes {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Bls24EsMultiEnvelopeBytes")
      .field("ephemeral_pk", &self.ephemeral_pk)
      .field("ciphertext_count", &self.ciphertexts.len())
      .finish()
  }
}

cfg_if! {
  if #[cfg(all(feature = "codec", feature = "serde"))] {
    use super::bls_bytes::from_image;

    use dash_types::serialize::hex as serde_hex;
    use serde::{Deserializer, Serializer};

    impl ::serde::Serialize for Bls24EsEnvelopeBytes {
      fn serialize<T: Serializer>(&self, serializer: T) -> Result<T::Ok, T::Error> {
        serde_hex::serialize(&self.to_bytes(), serializer)
      }
    }

    impl<'de> ::serde::Deserialize<'de> for Bls24EsEnvelopeBytes {
      fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        from_image(deserializer)
      }
    }

    impl ::serde::Serialize for Bls24EsMultiEnvelopeBytes {
      fn serialize<T: Serializer>(&self, serializer: T) -> Result<T::Ok, T::Error> {
        serde_hex::serialize(&self.to_bytes(), serializer)
      }
    }

    impl<'de> ::serde::Deserialize<'de> for Bls24EsMultiEnvelopeBytes {
      fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        from_image(deserializer)
      }
    }
  }
}

#[cfg(all(test, feature = "codec"))]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;

  use bitcoin_consensus_encoding::{decode_from_slice, Decode, DecodeError as SliceError, Decoder};
  use rstest::rstest;

  use core::fmt::Debug;

  const KEY: Bls24PkBytes = Bls24PkBytes::from_bytes([0xab; BLS24_PK_LEN]);

  fn envelope(ciphertext: Vec<u8>) -> Result<Bls24EsEnvelopeBytes, Bls24Error> {
    Bls24EsEnvelopeBytes::new(KEY, ciphertext)
  }

  fn multi(ciphertexts: Vec<Vec<u8>>) -> Result<Bls24EsMultiEnvelopeBytes, Bls24Error> {
    Bls24EsMultiEnvelopeBytes::new(KEY, ciphertexts)
  }

  /// Decodes a whole image through the buffered and the streaming decoders,
  /// which must agree, errors included.
  fn decoded<T>(image: &[u8]) -> Result<T, DecodeError>
  where
    T: BaseCodec + Debug + Decode + PartialEq,
    T::Decoder: Decoder<Error = DecodeError>,
  {
    let mut rest = image;
    let buffered = T::decode(&mut rest);
    assert!(buffered.is_err() || rest.is_empty());
    let streamed = decode_from_slice::<T>(image);
    assert_eq!(streamed.as_ref().ok(), buffered.as_ref().ok());
    assert_eq!(streamed.err(), buffered.as_ref().err().cloned().map(SliceError::Parse));
    buffered
  }

  /// Whether a decoding failed on the size bound, not on missing input.
  fn oversized<T>(decoded: &Result<T, DecodeError>) -> bool {
    matches!(decoded, Err(DecodeError::CompactSizeExceedsLimit { .. }))
  }

  /// Whether a decoding ran out of input.
  fn truncated<T>(decoded: &Result<T, DecodeError>) -> bool {
    matches!(decoded, Err(DecodeError::Eof { .. }))
  }

  #[rstest]
  fn layout_prefixes_each_ciphertext_with_its_length() {
    let encoded = envelope(vec![0x11; 3]).unwrap().to_bytes();
    assert_eq!(encoded[..BLS24_PK_LEN], [0xab; BLS24_PK_LEN]);
    assert_eq!(encoded[BLS24_PK_LEN..], [3, 0x11, 0x11, 0x11]);

    let encoded = multi(vec![vec![0x11; 2], vec![0x22]]).unwrap().to_bytes();
    assert_eq!(encoded[BLS24_PK_LEN..], [2, 2, 0x11, 0x11, 1, 0x22]);
  }

  #[rstest]
  #[case::empty(vec![])]
  #[case::tag_only(vec![0x11; BLS24_TAG_LEN])]
  fn envelope_codec_roundtrips(#[case] ciphertext: Vec<u8>) {
    let bag = envelope(ciphertext).unwrap();
    assert_eq!(
      Bls24EsEnvelopeBytes::decode(&mut bag.to_bytes().as_slice()).unwrap(),
      bag
    );
  }

  #[rstest]
  #[case::none(vec![])]
  #[case::mixed_lengths(vec![vec![0x11; 16], vec![], vec![0x22; 32]])]
  fn multi_codec_roundtrips(#[case] ciphertexts: Vec<Vec<u8>>) {
    let bag = multi(ciphertexts).unwrap();
    assert_eq!(
      Bls24EsMultiEnvelopeBytes::decode(&mut bag.to_bytes().as_slice()).unwrap(),
      bag
    );
  }

  /// A length claiming more than the input holds must fail rather than
  /// allocate for it.
  #[rstest]
  fn decode_rejects_overlong_lengths() {
    let mut encoded = envelope(vec![0x11; 3]).unwrap().to_bytes();
    encoded[BLS24_PK_LEN] = 0xfe;
    assert!(Bls24EsEnvelopeBytes::decode(&mut encoded.as_slice()).is_err());

    let mut encoded = multi(vec![vec![0x11; 3]]).unwrap().to_bytes();
    encoded[BLS24_PK_LEN + 1] = 0xfe;
    assert!(Bls24EsMultiEnvelopeBytes::decode(&mut encoded.as_slice()).is_err());
  }

  #[rstest]
  #[case::at_bound(BLS24_MAX_MULTI_RECIPIENTS, true)]
  #[case::past_bound(BLS24_MAX_MULTI_RECIPIENTS + 1, false)]
  fn the_recipient_count_is_bounded(#[case] count: usize, #[case] accepted: bool) {
    let mut encoded = KEY.as_bytes().to_vec();
    CompactSize::from(count).encode(&mut encoded);
    encoded.resize(encoded.len() + count, 0);
    assert_eq!(decoded::<Bls24EsMultiEnvelopeBytes>(&encoded).is_ok(), accepted);
    assert_eq!(
      multi(vec![Vec::new(); count]).err(),
      (!accepted).then_some(Bls24Error::IndexTooLarge)
    );
  }

  /// An envelope encoding to exactly the bound decodes whole either way, and
  /// one a byte longer is neither built nor decoded. Cut short, it is
  /// truncated rather than oversized.
  #[rstest]
  fn envelope_encodes_to_at_most_the_bound() {
    let wide = envelope(vec![0x11; 0x1_0000]).unwrap().to_bytes().len();
    let mut ciphertext = vec![0x11; 0x1_0000 + BLS24_MAX_ENVELOPE_LEN - wide];
    let bag = envelope(ciphertext.clone()).unwrap();
    let image = bag.to_bytes();
    assert_eq!(image.len(), BLS24_MAX_ENVELOPE_LEN);
    assert_eq!(decoded(&image), Ok(bag));
    assert!(truncated(&decoded::<Bls24EsEnvelopeBytes>(&image[..image.len() - 1])));

    ciphertext.push(0x11);
    assert_eq!(envelope(ciphertext.clone()), Err(Bls24Error::EnvelopeTooLarge));
    let over = Bls24EsEnvelopeBytes {
      ephemeral_pk: KEY,
      ciphertext,
    };
    assert!(oversized(&decoded::<Bls24EsEnvelopeBytes>(&over.to_bytes())));
  }

  /// The bound counts the count prefix and each length prefix at every
  /// width, that of a trailing empty ciphertext included.
  #[rstest]
  #[case::narrow_count(vec![vec![0x11; 0xfc], vec![0x11; 0xfd]], 0)]
  #[case::wide_count(vec![Vec::new(); 0xfc], 0)]
  #[case::empty_tail(Vec::new(), 1)]
  fn multi_encodes_to_at_most_the_bound(#[case] mut ciphertexts: Vec<Vec<u8>>, #[case] empty_tail: usize) {
    let grown = ciphertexts.len();
    ciphertexts.push(vec![0x22; 0x1_0000]);
    ciphertexts.resize(grown + 1 + empty_tail, Vec::new());
    let wide = multi(ciphertexts.clone()).unwrap().to_bytes().len();
    ciphertexts[grown].resize(0x1_0000 + BLS24_MAX_ENVELOPE_LEN - wide, 0x22);
    let bag = multi(ciphertexts.clone()).unwrap();
    let image = bag.to_bytes();
    assert_eq!(image.len(), BLS24_MAX_ENVELOPE_LEN);
    assert_eq!(decoded(&image), Ok(bag));
    assert!(truncated(&decoded::<Bls24EsMultiEnvelopeBytes>(
      &image[..image.len() - 1]
    )));

    ciphertexts[grown].push(0x22);
    assert_eq!(multi(ciphertexts.clone()), Err(Bls24Error::EnvelopeTooLarge));
    let over = Bls24EsMultiEnvelopeBytes {
      ephemeral_pk: KEY,
      ciphertexts,
    };
    assert!(oversized(&decoded::<Bls24EsMultiEnvelopeBytes>(&over.to_bytes())));
  }

  /// A length prefix starting within the bound is sized from its first byte,
  /// and one ending past the bound is refused unread. Both decoders then
  /// report the same least length.
  #[rstest]
  #[case::cut_3_byte_prefix_at_the_bound(&[0xfd], BLS24_MAX_ENVELOPE_LEN - 3, None)]
  #[case::cut_3_byte_prefix_past_it(&[0xfd], BLS24_MAX_ENVELOPE_LEN - 2, Some(BLS24_MAX_ENVELOPE_LEN + 1))]
  #[case::cut_5_byte_prefix_at_the_bound(&[0xfe], BLS24_MAX_ENVELOPE_LEN - 5, None)]
  #[case::cut_5_byte_prefix_past_it(&[0xfe], BLS24_MAX_ENVELOPE_LEN - 4, Some(BLS24_MAX_ENVELOPE_LEN + 1))]
  #[case::cut_9_byte_prefix_at_the_bound(&[0xff], BLS24_MAX_ENVELOPE_LEN - 9, None)]
  #[case::cut_9_byte_prefix_past_it(&[0xff], BLS24_MAX_ENVELOPE_LEN - 8, Some(BLS24_MAX_ENVELOPE_LEN + 1))]
  #[case::content_past_the_bound(&[16; 17], BLS24_MAX_ENVELOPE_LEN - 1, Some(BLS24_MAX_ENVELOPE_LEN + 16))]
  #[case::narrow_prefix_past_it(&[16; 17], BLS24_MAX_ENVELOPE_LEN, Some(BLS24_MAX_ENVELOPE_LEN + 1))]
  #[case::wide_prefix_past_it(&[0xfd, 0, 1], BLS24_MAX_ENVELOPE_LEN, Some(BLS24_MAX_ENVELOPE_LEN + 1))]
  fn prefixes_count_to_their_end(#[case] tail: &[u8], #[case] at: usize, #[case] least: Option<usize>) {
    let wide = multi(vec![vec![0x22; 0x1_0000], Vec::new()]).unwrap().to_bytes().len();
    // The second ciphertext's prefix starts at `at`, followed by `tail`.
    let bag = Bls24EsMultiEnvelopeBytes {
      ephemeral_pk: KEY,
      ciphertexts: vec![vec![0x22; 0x1_0000 + at + 1 - wide], Vec::new()],
    };
    let mut image = bag.to_bytes();
    image.pop();
    image.extend(tail);
    let decoded = decoded::<Bls24EsMultiEnvelopeBytes>(&image);
    match least {
      Some(least) => assert_eq!(decoded, Err(past_bound(least))),
      None => assert!(truncated(&decoded)),
    }
  }

  #[rstest]
  #[case::tag_only([0xab; BLS24_PK_LEN], BLS24_TAG_LEN, None)]
  #[case::short([0xab; BLS24_PK_LEN], BLS24_TAG_LEN - 1, Some(Bls24Error::InvalidCiphertextLength))]
  #[case::null_key([0; BLS24_PK_LEN], BLS24_TAG_LEN, Some(Bls24Error::InvalidPublicKey))]
  fn check_validates_each_field(
    #[case] ephemeral_pk: [u8; BLS24_PK_LEN],
    #[case] len: usize,
    #[case] fault: Option<Bls24Error>,
  ) {
    let bag = Bls24EsEnvelopeBytes::new(Bls24PkBytes::from_bytes(ephemeral_pk), vec![0x11; len]).unwrap();
    assert_eq!(bag.check(), fault);
  }

  /// A suffix the decoder never reaches would re-serialize shortened, so the
  /// image has to be consumed whole.
  #[cfg(feature = "serde")]
  #[rstest]
  fn serde_reads_whole_images_only() {
    use dash_dev::{assert_json_rt, json_rejects};
    use hex_conservative::DisplayHex;

    let suffixed = |mut image: Vec<u8>| {
      image.push(0xff);
      alloc::format!("\"{}\"", image.as_hex())
    };
    assert_json_rt(&envelope(vec![0x11; 16]).unwrap());
    assert_json_rt(&multi(vec![vec![0x11; 16], vec![0x22; 16]]).unwrap());
    assert!(json_rejects::<Bls24EsEnvelopeBytes>(&suffixed(
      envelope(vec![0x11; 16]).unwrap().to_bytes()
    )));
    assert!(json_rejects::<Bls24EsMultiEnvelopeBytes>(&suffixed(
      multi(vec![vec![0x11; 16]]).unwrap().to_bytes()
    )));
  }
}
