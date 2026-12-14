//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! BLS12-381 Diffie-Hellman byte bags, the shared secret and its envelopes.

#[cfg(feature = "codec")]
use crate::bls::BlsError;
use crate::bls12::Bls12PkBytes;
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
use hex_conservative::DisplayHex;

use core::fmt;

/// Raw shared secret length (G1 compressed).
pub const BLS12_SHARED_LEN: usize = 48;

/// Byte length of the seed an encrypted message derives its IVs from.
pub const BLS12_IV_SEED_LEN: usize = 32;

/// Largest recipient count (and index), an IV is derived for.
pub const BLS12_MAX_MULTI_RECIPIENTS: usize = 2048;

make_sbytes! {
  /// A Diffie-Hellman shared key, `sk * peer_pk`.
  Bls12Shared, BLS12_SHARED_LEN, nocodec
}

/// An envelope of AES-256-CBC ciphertext under an ephemeral key.
#[derive(Clone, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "codec", derive(TypeId))]
pub struct Bls12EsEnvelopeBytes {
  ephemeral_pk: Bls12PkBytes,
  iv_seed: [u8; BLS12_IV_SEED_LEN],
  ciphertext: Vec<u8>,
}

#[cfg(feature = "codec")]
impl BaseCodec for Bls12EsEnvelopeBytes {
  fn decode(data: &mut &[u8]) -> Result<Self, DecodeError> {
    let ephemeral_pk = Bls12PkBytes::decode(data)?;
    let iv_seed = <[u8; BLS12_IV_SEED_LEN]>::decode(data)?;
    let len = CompactSize::decode_len(data, MAX_SER_SIZE)?;
    Ok(Self {
      ephemeral_pk,
      iv_seed,
      ciphertext: read_bytes(data, len)?.to_vec(),
    })
  }

  fn encode(&self, buf: &mut impl EncodeBuf) {
    self.ephemeral_pk.encode(buf);
    self.iv_seed.encode(buf);
    CompactSize::from(self.ciphertext.len()).encode(buf);
    buf.extend_from_slice(&self.ciphertext); // nosemgrep: codec-no-raw-extend
  }
}

#[cfg(feature = "codec")]
impl_type!(Bls12EsEnvelopeBytes);

#[cfg(feature = "codec")]
impl Checkable for Bls12EsEnvelopeBytes {
  type Error = BlsError;

  fn check(&self) -> Option<BlsError> {
    if self.ephemeral_pk.is_null() {
      return Some(BlsError::InvalidPublicKey);
    }
    if self.ciphertext.is_empty() {
      return Some(BlsError::InvalidCiphertextLength);
    }
    if self.iv_seed.iter().all(|&b| b == 0) {
      return Some(BlsError::InvalidIvSeed);
    }
    None
  }
}

#[cfg(feature = "codec")]
impl Hashable for Bls12EsEnvelopeBytes {
  type Hash = Hash256;

  fn hash(&self) -> Self::Hash {
    Hash256::from_lendian(Sha256d::hash(&self.to_bytes()).to_byte_array())
  }
}

impl Bls12EsEnvelopeBytes {
  /// Constructs from raw components.
  pub fn new(ephemeral_pk: Bls12PkBytes, iv_seed: [u8; BLS12_IV_SEED_LEN], ciphertext: Vec<u8>) -> Self {
    Self {
      ephemeral_pk,
      iv_seed,
      ciphertext,
    }
  }

  /// Borrows the ciphertext.
  pub fn ciphertext(&self) -> &[u8] {
    &self.ciphertext
  }

  /// The ephemeral public key the sender encrypted under.
  pub fn ephemeral_pk(&self) -> &Bls12PkBytes {
    &self.ephemeral_pk
  }

  /// The seed the recipient's IV is derived from.
  pub fn iv_seed(&self) -> &[u8; BLS12_IV_SEED_LEN] {
    &self.iv_seed
  }
}

#[cfg(feature = "codec")]
impl Bls12EsEnvelopeBytes {
  /// The full wire image.
  pub fn to_bytes(&self) -> Vec<u8> {
    let mut buf = Vec::new();
    self.encode(&mut buf);
    buf
  }
}

impl fmt::Debug for Bls12EsEnvelopeBytes {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Bls12EsEnvelopeBytes")
      .field("ephemeral_pk", &self.ephemeral_pk)
      .field("iv_seed", &self.iv_seed.as_hex())
      .field("ciphertext_len", &self.ciphertext.len())
      .finish()
  }
}

/// One ciphertext per recipient under an ephemeral key.
#[derive(Clone, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "codec", derive(TypeId))]
pub struct Bls12EsMultiEnvelopeBytes {
  ephemeral_pk: Bls12PkBytes,
  iv_seed: [u8; BLS12_IV_SEED_LEN],
  ciphertexts: Vec<Vec<u8>>,
}

#[cfg(feature = "codec")]
impl BaseCodec for Bls12EsMultiEnvelopeBytes {
  fn decode(data: &mut &[u8]) -> Result<Self, DecodeError> {
    let ephemeral_pk = Bls12PkBytes::decode(data)?;
    let iv_seed = <[u8; BLS12_IV_SEED_LEN]>::decode(data)?;

    // Each element is a `Vec` far wider than the length prefix that admitted it
    // so capacity is grown against content, not reserved.
    let count = CompactSize::decode_len(data, BLS12_MAX_MULTI_RECIPIENTS)?;
    let mut ciphertexts = Vec::new();
    for _ in 0..count {
      let len = CompactSize::decode_len(data, MAX_SER_SIZE)?;
      ciphertexts.push(read_bytes(data, len)?.to_vec());
    }

    Ok(Self {
      ephemeral_pk,
      iv_seed,
      ciphertexts,
    })
  }

  fn encode(&self, buf: &mut impl EncodeBuf) {
    self.ephemeral_pk.encode(buf);
    self.iv_seed.encode(buf);
    CompactSize::from(self.ciphertexts.len()).encode(buf);
    for envelope in &self.ciphertexts {
      CompactSize::from(envelope.len()).encode(buf);
      buf.extend_from_slice(envelope); // nosemgrep: codec-no-raw-extend
    }
  }
}

#[cfg(feature = "codec")]
impl_type!(Bls12EsMultiEnvelopeBytes);

#[cfg(feature = "codec")]
impl Hashable for Bls12EsMultiEnvelopeBytes {
  type Hash = Hash256;

  fn hash(&self) -> Self::Hash {
    Hash256::from_lendian(Sha256d::hash(&self.to_bytes()).to_byte_array())
  }
}

impl Bls12EsMultiEnvelopeBytes {
  /// Constructs from raw components.
  pub fn new(ephemeral_pk: Bls12PkBytes, iv_seed: [u8; BLS12_IV_SEED_LEN], ciphertexts: Vec<Vec<u8>>) -> Self {
    Self {
      ephemeral_pk,
      iv_seed,
      ciphertexts,
    }
  }

  /// Borrows the per-recipient ciphertexts.
  pub fn ciphertexts(&self) -> &[Vec<u8>] {
    &self.ciphertexts
  }

  /// The ephemeral public key the sender encrypted under.
  pub fn ephemeral_pk(&self) -> &Bls12PkBytes {
    &self.ephemeral_pk
  }

  /// The seed every recipient's IV is derived from.
  pub fn iv_seed(&self) -> &[u8; BLS12_IV_SEED_LEN] {
    &self.iv_seed
  }
}

#[cfg(feature = "codec")]
impl Bls12EsMultiEnvelopeBytes {
  /// The full wire image.
  pub fn to_bytes(&self) -> Vec<u8> {
    let mut buf = Vec::new();
    self.encode(&mut buf);
    buf
  }
}

impl fmt::Debug for Bls12EsMultiEnvelopeBytes {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Bls12EsMultiEnvelopeBytes")
      .field("ephemeral_pk", &self.ephemeral_pk)
      .field("iv_seed", &self.iv_seed.as_hex())
      .field("ciphertext_count", &self.ciphertexts.len())
      .finish()
  }
}

cfg_if! {
  if #[cfg(feature = "codec")] {
    cfg_if! {
      if #[cfg(feature = "serde")] {
        use dash_types::serialize::hex as serde_hex;
        use serde::de::Error as DeError;
        use serde::{Deserializer, Serializer};

        /// Decodes a whole hex image, rejecting any unconsumed tail.
        pub(super) fn from_image<'de, T: BaseCodec, D: Deserializer<'de>>(deserializer: D) -> Result<T, D::Error> {
          let bytes: Vec<u8> = serde_hex::deserialize(deserializer)?;
          let mut cursor = bytes.as_slice();
          let value = T::decode(&mut cursor).map_err(DeError::custom)?;

          if !cursor.is_empty() {
            return Err(DeError::custom("trailing bytes after encoded value"));
          }

          Ok(value)
        }

        impl ::serde::Serialize for Bls12EsEnvelopeBytes {
          fn serialize<T: Serializer>(&self, serializer: T) -> Result<T::Ok, T::Error> {
            serde_hex::serialize(&self.to_bytes(), serializer)
          }
        }

        impl<'de> ::serde::Deserialize<'de> for Bls12EsEnvelopeBytes {
          fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            from_image(deserializer)
          }
        }

        impl ::serde::Serialize for Bls12EsMultiEnvelopeBytes {
          fn serialize<T: Serializer>(&self, serializer: T) -> Result<T::Ok, T::Error> {
            serde_hex::serialize(&self.to_bytes(), serializer)
          }
        }

        impl<'de> ::serde::Deserialize<'de> for Bls12EsMultiEnvelopeBytes {
          fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            from_image(deserializer)
          }
        }
      }
    }
  }
}

#[cfg(all(test, feature = "codec"))]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;

  use rstest::rstest;

  fn envelope(ciphertext: Vec<u8>) -> Bls12EsEnvelopeBytes {
    Bls12EsEnvelopeBytes::new(
      Bls12PkBytes::from_bytes([0xab; 48]),
      [0xcd; BLS12_IV_SEED_LEN],
      ciphertext,
    )
  }

  fn multi(ciphertexts: Vec<Vec<u8>>) -> Bls12EsMultiEnvelopeBytes {
    Bls12EsMultiEnvelopeBytes::new(
      Bls12PkBytes::from_bytes([0xab; 48]),
      [0xcd; BLS12_IV_SEED_LEN],
      ciphertexts,
    )
  }

  #[rstest]
  fn layout_matches_reference() {
    let encoded = envelope(vec![0x11; 3]).to_bytes();

    assert_eq!(encoded[..48], [0xab; 48]);
    assert_eq!(encoded[48..80], [0xcd; 32]);
    assert_eq!(encoded[80], 3);
    assert_eq!(encoded.len(), 84);

    let encoded = multi(vec![vec![0x11; 2], vec![0x22; 1]]).to_bytes();
    assert_eq!(encoded[80], 2, "envelope count precedes the ciphertexts");
    assert_eq!(encoded[81], 2);
    assert_eq!(encoded[84], 1);
    assert_eq!(encoded.len(), 86);
  }

  #[rstest]
  #[case::empty(vec![])]
  #[case::one_block(vec![0x11; 16])]
  fn envelope_codec_roundtrips(#[case] ciphertext: Vec<u8>) {
    let bag = envelope(ciphertext);
    let encoded = bag.to_bytes();
    assert_eq!(Bls12EsEnvelopeBytes::decode(&mut encoded.as_slice()).unwrap(), bag);
  }

  #[rstest]
  #[case::none(vec![])]
  #[case::mixed_lengths(vec![vec![0x11; 16], vec![], vec![0x22; 32]])]
  fn multi_codec_roundtrips(#[case] ciphertexts: Vec<Vec<u8>>) {
    let bag = multi(ciphertexts);
    let encoded = bag.to_bytes();
    assert_eq!(Bls12EsMultiEnvelopeBytes::decode(&mut encoded.as_slice()).unwrap(), bag);
  }

  #[rstest]
  fn decode_leaves_trailing_input_for_the_next_reader() {
    let bag = envelope(vec![0x11; 16]);
    let image: Vec<u8> = bag.to_bytes().into_iter().chain([0xff; 4]).collect();

    let mut cursor = image.as_slice();
    assert_eq!(Bls12EsEnvelopeBytes::decode(&mut cursor).unwrap(), bag);
    assert_eq!(cursor, [0xff; 4], "the suffix is the caller's to read");
  }

  /// A length claiming more than the input holds must fail rather than
  /// allocate for it.
  #[rstest]
  fn decode_rejects_overlong_lengths() {
    let mut encoded = envelope(vec![0x11; 3]).to_bytes();
    encoded[80] = 0xfe;
    assert!(Bls12EsEnvelopeBytes::decode(&mut encoded.as_slice()).is_err());

    let mut encoded = multi(vec![vec![0x11; 3]]).to_bytes();
    encoded[80] = 0xfe;
    assert!(Bls12EsMultiEnvelopeBytes::decode(&mut encoded.as_slice()).is_err());
  }

  /// Null key, empty ciphertext, null seed, and nothing besides.
  ///
  /// A fault the reference does not name is not ours to add, which is also
  /// why the multi-recipient bag has no `Checkable` at all. A misaligned
  /// envelope clears the gate and is left to fail at the cipher.
  #[rstest]
  #[case::whole_block([0xab; 48], [0xcd; BLS12_IV_SEED_LEN], vec![0x11; 16], None)]
  #[case::misaligned([0xab; 48], [0xcd; BLS12_IV_SEED_LEN], vec![0x11; 17], None)]
  #[case::empty_data([0xab; 48], [0xcd; BLS12_IV_SEED_LEN], vec![], Some(BlsError::InvalidCiphertextLength))]
  #[case::null_seed([0xab; 48], [0; BLS12_IV_SEED_LEN], vec![0x11; 16], Some(BlsError::InvalidIvSeed))]
  #[case::null_key([0; 48], [0xcd; BLS12_IV_SEED_LEN], vec![0x11; 16], Some(BlsError::InvalidPublicKey))]
  fn check_validates_each_field(
    #[case] ephemeral_pk: [u8; 48],
    #[case] iv_seed: [u8; BLS12_IV_SEED_LEN],
    #[case] ciphertext: Vec<u8>,
    #[case] fault: Option<BlsError>,
  ) {
    let bag = Bls12EsEnvelopeBytes::new(Bls12PkBytes::from_bytes(ephemeral_pk), iv_seed, ciphertext);
    assert_eq!(bag.check(), fault);
  }

  cfg_if! {
    if #[cfg(feature = "bls")] {
      use crate::tests::bls12::RSEED;
      use crate::bls::{BlsScChia, BlsScIetf, BlsScheme};
      use crate::bls12::{Bls12PublicKey, Bls12SecretKey};

      use dash_dev::{arr_from_hex, vec_from_hex, Corpus};
      use serde::Deserialize;

      #[derive(Deserialize)]
      struct EnvelopeVec {
        ct_len: usize,
        image: String,
      }

      #[derive(Deserialize)]
      struct MultiVec {
        ct_lens: Vec<usize>,
        image: String,
      }

      #[derive(Deserialize)]
      struct EncryptedVec {
        recipients: Vec<RecipientVec>,
        image: String,
      }

      #[derive(Deserialize)]
      struct RecipientVec {
        sk: String,
        plaintext: String,
      }

      fn assert_codec_vectors<S: BlsScheme>(scheme: &str) {
        let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "bls12_envelope").scope(scheme);
        let eph_pk = Bls12SecretKey::<S>::from_ikm(&RSEED[1]).unwrap().public_key().to_bytes();

        for v in corpus.vectors::<EnvelopeVec>("envelope") {
          let image = vec_from_hex(&v.image);
          let bag = Bls12EsEnvelopeBytes::decode(&mut image.as_slice()).unwrap();

          assert_eq!(bag.ephemeral_pk().as_bytes(), &eph_pk);
          assert_eq!(bag.iv_seed(), &RSEED[1]);
          assert_eq!(bag.ciphertext().len(), v.ct_len);
          assert_eq!(bag.to_bytes(), image);
        }

        for v in corpus.vectors::<MultiVec>("multi") {
          let image = vec_from_hex(&v.image);
          let bag = Bls12EsMultiEnvelopeBytes::decode(&mut image.as_slice()).unwrap();

          assert_eq!(bag.ephemeral_pk().as_bytes(), &eph_pk);
          assert_eq!(bag.iv_seed(), &RSEED[1]);
          assert_eq!(bag.ciphertexts().iter().map(Vec::len).collect::<Vec<_>>(), v.ct_lens);
          assert_eq!(bag.to_bytes(), image);
        }
      }

      #[rstest]
      #[case::chia(assert_codec_vectors::<BlsScChia>, "chia")]
      #[case::ietf(assert_codec_vectors::<BlsScIetf>, "ietf")]
      fn codec_matches_the_reference(#[case] assertion: fn(&str), #[case] scheme: &str) {
        assertion(scheme);
      }

      /// Each list of encrypted sets keys its ciphertexts with the leading
      /// 32 bytes of the shared point's encoding under `T`, the basic one in
      /// `encrypted_basic` and the legacy one in `encrypted_legacy`. Through
      /// `T`, every ciphertext decrypts to its plaintext and a set the crate
      /// can encrypt comes out as the same image; through the other encoding
      /// `O`, a ciphertext decrypts to other bytes.
      ///
      /// The corpus records an empty ciphertext for an empty plaintext, which
      /// the crate neither writes nor decrypts.
      fn assert_encrypted_vectors<S: BlsScheme, T: BlsScheme, O: BlsScheme>(scheme: &str, list: &str) {
        let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "bls12_envelope").scope(scheme);
        let eph_sk = Bls12SecretKey::<S>::from_ikm(&RSEED[1]).unwrap();
        let (mut decrypted, mut empty, mut reproduced) = (0, 0, 0);

        for v in corpus.vectors::<EncryptedVec>(list) {
          let image = vec_from_hex(&v.image);
          let multi = Bls12EsMultiEnvelopeBytes::decode(&mut image.as_slice()).unwrap().to::<S>().unwrap();
          let sks: Vec<Bls12SecretKey<S>> =
            v.recipients.iter().map(|r| Bls12SecretKey::from_bytes(&arr_from_hex(&r.sk)).unwrap()).collect();
          let plaintexts: Vec<Vec<u8>> = v.recipients.iter().map(|r| vec_from_hex(&r.plaintext)).collect();
          assert_eq!(multi.ciphertexts().len(), sks.len());

          for (i, (sk, plaintext)) in sks.iter().zip(&plaintexts).enumerate() {
            let envelope = multi.to_envelope(i).unwrap();
            if plaintext.is_empty() {
              empty += 1;
              assert!(envelope.ciphertext().is_empty());
              assert_eq!(
                sk.decrypt_multi_es_aes256cbc_unauth_rawdh_as::<T>(&multi, i).unwrap_err(),
                BlsError::InvalidCiphertextLength
              );
              assert_eq!(
                sk.decrypt_es_aes256cbc_unauth_rawdh_as::<T>(&envelope, i).unwrap_err(),
                BlsError::InvalidCiphertextLength
              );
            } else {
              decrypted += 1;
              assert_eq!(*sk.decrypt_multi_es_aes256cbc_unauth_rawdh_as::<T>(&multi, i).unwrap(), *plaintext);
              assert_eq!(*sk.decrypt_es_aes256cbc_unauth_rawdh_as::<T>(&envelope, i).unwrap(), *plaintext);
              assert_ne!(*sk.decrypt_multi_es_aes256cbc_unauth_rawdh_as::<O>(&multi, i).unwrap(), *plaintext);
              assert_ne!(*sk.decrypt_es_aes256cbc_unauth_rawdh_as::<O>(&envelope, i).unwrap(), *plaintext);
            }
          }

          let pks: Vec<Bls12PublicKey<S>> = sks.iter().map(Bls12SecretKey::public_key).collect();
          let pk_refs: Vec<&Bls12PublicKey<S>> = pks.iter().collect();
          let pt_refs: Vec<&[u8]> = plaintexts.iter().map(Vec::as_slice).collect();
          let ours =
            Bls12PublicKey::encrypt_multi_es_aes256cbc_unauth_rawdh_with::<T>(&eph_sk, &RSEED[1], &pk_refs, &pt_refs);
          if plaintexts.iter().all(|p| !p.is_empty()) {
            reproduced += 1;
            let ours = ours.unwrap();
            let envelope = pks[0].encrypt_es_aes256cbc_unauth_rawdh_with::<T>(&eph_sk, &RSEED[1], &plaintexts[0]).unwrap();
            assert_eq!(Some(envelope), ours.to_envelope(0));
            assert_eq!(Bls12EsMultiEnvelopeBytes::from(&ours).to_bytes(), image);
          } else {
            assert_eq!(ours.unwrap_err(), BlsError::InvalidPlaintextLength);
          }
        }
        assert_eq!((decrypted, empty, reproduced), (4, 1, 1), "every recorded envelope is read");
      }

      #[rstest]
      #[case::chia_as_ietf(assert_encrypted_vectors::<BlsScChia, BlsScIetf, BlsScChia>, "chia", "encrypted_basic")]
      #[case::chia_as_chia(assert_encrypted_vectors::<BlsScChia, BlsScChia, BlsScIetf>, "chia", "encrypted_legacy")]
      #[case::ietf_as_ietf(assert_encrypted_vectors::<BlsScIetf, BlsScIetf, BlsScChia>, "ietf", "encrypted_basic")]
      #[case::ietf_as_chia(assert_encrypted_vectors::<BlsScIetf, BlsScChia, BlsScIetf>, "ietf", "encrypted_legacy")]
      fn encrypted_envelopes_match_the_reference(
        #[case] assertion: fn(&str, &str),
        #[case] scheme: &str,
        #[case] list: &str,
      ) {
        assertion(scheme, list);
      }
    }
  }

  cfg_if! {
    if #[cfg(feature = "serde")] {
      use dash_dev::assert_json_rt;

      #[rstest]
      fn serde_roundtrips() {
        assert_json_rt(&envelope(vec![0x11; 16]));
        assert_json_rt(&multi(vec![vec![0x11; 16], vec![0x22; 16]]));
      }

      /// A suffix the decoder never reaches would re-serialize shortened, so
      /// the image has to be consumed whole.
      #[rstest]
      fn serde_rejects_trailing_bytes() {
        use dash_dev::json_rejects;

        fn quoted(bytes: &[u8]) -> String {
          alloc::format!("\"{}\"", bytes.as_hex())
        }

        fn with_suffix(bytes: &[u8]) -> Vec<u8> {
          let mut padded = bytes.to_vec();
          padded.push(0xff);
          padded
        }

        let image = envelope(vec![0x11; 16]).to_bytes();
        assert!(!json_rejects::<Bls12EsEnvelopeBytes>(&quoted(&image)));
        assert!(json_rejects::<Bls12EsEnvelopeBytes>(&quoted(&with_suffix(&image))));

        let image = multi(vec![vec![0x11; 16]]).to_bytes();
        assert!(!json_rejects::<Bls12EsMultiEnvelopeBytes>(&quoted(&image)));
        assert!(json_rejects::<Bls12EsMultiEnvelopeBytes>(&quoted(&with_suffix(&image))));
      }
    }
  }
}
