//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! AES-256 in CBC mode, unpadded and PKCS#7 padded, and in GCM keyed by
//! HKDF-SHA256.

use crate::prelude::*;

#[cfg(any(feature = "bls", feature = "ecdsa"))]
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
#[cfg(any(feature = "bls", feature = "ecdsa"))]
use aes::Aes256;
#[cfg(any(feature = "bls24", feature = "hke"))]
use aes_gcm::aead::{Aead, Payload};
#[cfg(any(feature = "bls24", feature = "hke"))]
use aes_gcm::Aes256Gcm;
#[cfg(not(any(feature = "bls", feature = "ecdsa")))]
use aes_gcm::KeyInit;
#[cfg(any(feature = "bls24", feature = "hke"))]
use hkdf::Hkdf;
#[cfg(any(feature = "bls24", feature = "hke"))]
use sha2::Sha256;
#[cfg(feature = "ecdsa")]
use subtle::{ConstantTimeEq, ConstantTimeLess};
#[cfg(any(feature = "bls", feature = "ecdsa"))]
use zeroize::Zeroize;
use zeroize::Zeroizing;

/// AES block length in bytes.
#[cfg(any(feature = "bls", feature = "ecdsa"))]
pub(crate) const AES_BLOCK_LEN: usize = 16;

/// AES-256 key length in bytes.
pub(crate) const AES_KEY_LEN: usize = 32;

/// AES-256-GCM nonce length in bytes.
#[cfg(any(feature = "bls24", feature = "hke"))]
const GCM_NONCE_LEN: usize = 12;

/// Encrypts under unpadded AES-256-CBC, or `None` when the input is not a
/// whole number of blocks.
#[cfg(feature = "bls")]
pub(crate) fn encrypt_cbc(key: &[u8; AES_KEY_LEN], iv: &[u8; AES_BLOCK_LEN], plaintext: &[u8]) -> Option<Vec<u8>> {
  if !plaintext.len().is_multiple_of(AES_BLOCK_LEN) {
    return None;
  }
  Some(encrypt_cbc_blocks(key, iv, plaintext))
}

/// Encrypts whole blocks under AES-256-CBC, dropping a partial trailing one.
#[cfg(any(feature = "bls", feature = "ecdsa"))]
fn encrypt_cbc_blocks(key: &[u8; AES_KEY_LEN], iv: &[u8; AES_BLOCK_LEN], plaintext: &[u8]) -> Vec<u8> {
  let cipher = Aes256::new(key.into());
  let mut output = Vec::with_capacity(plaintext.len());
  let mut chain = *iv;

  for plain in plaintext.as_chunks::<AES_BLOCK_LEN>().0 {
    let mut block = aes::Block::default();
    for (out, (p, c)) in block.iter_mut().zip(plain.iter().zip(&chain)) {
      *out = p ^ c;
    }
    cipher.encrypt_block(&mut block);
    chain.copy_from_slice(&block);
    output.extend_from_slice(&block); // nosemgrep: codec-no-raw-extend
  }

  output
}

/// Decrypts under unpadded AES-256-CBC, or `None` when the input is not a
/// whole number of blocks.
#[cfg(any(feature = "bls", feature = "ecdsa"))]
pub(crate) fn decrypt_cbc(
  key: &[u8; AES_KEY_LEN],
  iv: &[u8; AES_BLOCK_LEN],
  ciphertext: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
  if !ciphertext.len().is_multiple_of(AES_BLOCK_LEN) {
    return None;
  }

  let cipher = Aes256::new(key.into());
  let mut output = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
  let mut chain = *iv;

  for cipher_text in ciphertext.as_chunks::<AES_BLOCK_LEN>().0 {
    let mut block = aes::Block::default();
    block.copy_from_slice(cipher_text);
    cipher.decrypt_block(&mut block);
    for (out, c) in block.iter().zip(&chain) {
      output.push(out ^ c);
    }
    chain.copy_from_slice(cipher_text);
    block[..].zeroize();
  }

  Some(output)
}

/// Encrypts under AES-256-CBC, padding the input to whole blocks with PKCS#7.
#[cfg(feature = "ecdsa")]
pub(crate) fn encrypt_cbcpkcs7(key: &[u8; AES_KEY_LEN], iv: &[u8; AES_BLOCK_LEN], plaintext: &[u8]) -> Vec<u8> {
  let pad = AES_BLOCK_LEN - plaintext.len() % AES_BLOCK_LEN;
  let mut padded = Zeroizing::new(Vec::with_capacity(plaintext.len() + pad));
  padded.extend_from_slice(plaintext); // nosemgrep: codec-no-raw-extend
  padded.resize(plaintext.len() + pad, pad as u8);
  encrypt_cbc_blocks(key, iv, &padded)
}

/// Decrypts under AES-256-CBC and strips PKCS#7 padding, or `None` when the
/// input is empty, not a whole number of blocks, or badly padded.
#[cfg(feature = "ecdsa")]
pub(crate) fn decrypt_cbcpkcs7(
  key: &[u8; AES_KEY_LEN],
  iv: &[u8; AES_BLOCK_LEN],
  ciphertext: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
  let mut plaintext = decrypt_cbc(key, iv, ciphertext)?;
  let (&pad, _) = plaintext.split_last()?;
  let tail = &plaintext[plaintext.len() - AES_BLOCK_LEN..];
  let mut valid = !pad.ct_eq(&0) & !(AES_BLOCK_LEN as u8).ct_lt(&pad);
  for (back, byte) in (0u8..).zip(tail.iter().rev()) {
    let in_pad = back.ct_lt(&pad);
    valid &= !in_pad | byte.ct_eq(&pad);
  }
  if !bool::from(valid) {
    return None;
  }
  let len = plaintext.len() - usize::from(pad);
  plaintext.truncate(len);
  Some(plaintext)
}

/// Stack bytes wiped after an HKDF-SHA256 step, the figure `zeroize`
/// documents and well above the depth of HMAC-SHA256.
#[cfg(any(feature = "bls24", feature = "hke"))]
pub(crate) const STACK_WIPE_LEN: usize = 64 * 1024;

/// Fills `okm` from the concatenation of `info`. Kept out of line so that
/// `zeroize_stack` reaches the HMAC temporaries `hkdf` leaves behind.
#[cfg(any(feature = "bls24", feature = "hke"))]
#[inline(never)]
fn gcm_okm(hkdf: &Hkdf<Sha256>, info: &[&[u8]], okm: &mut [u8]) -> Option<()> {
  hkdf.expand_multi_info(info, okm).ok()
}

/// Derives a cipher and its nonce from the concatenation of `info`.
#[cfg(any(feature = "bls24", feature = "hke"))]
fn gcm_cipher(hkdf: &Hkdf<Sha256>, info: &[&[u8]]) -> Option<(Aes256Gcm, Zeroizing<[u8; GCM_NONCE_LEN]>)> {
  let mut okm = Zeroizing::new([0u8; AES_KEY_LEN + GCM_NONCE_LEN]);
  let expanded = gcm_okm(hkdf, info, &mut *okm);
  zeroize::zeroize_stack::<STACK_WIPE_LEN>();
  expanded?;
  let mut key = Zeroizing::new([0u8; AES_KEY_LEN]);
  key.copy_from_slice(&okm[..AES_KEY_LEN]);
  let mut nonce = Zeroizing::new([0u8; GCM_NONCE_LEN]);
  nonce.copy_from_slice(&okm[AES_KEY_LEN..]);
  Some((Aes256Gcm::new((&*key).into()), nonce))
}

/// Encrypts under AES-256-GCM keyed by HKDF-SHA256 and authenticates `aad`,
/// or `None` when the plaintext is too long.
#[cfg(any(feature = "bls24", feature = "hke"))]
pub(crate) fn encrypt_gcm_hkdfsha256(
  hkdf: &Hkdf<Sha256>,
  info: &[&[u8]],
  plaintext: &[u8],
  aad: &[u8],
) -> Option<Vec<u8>> {
  let (cipher, nonce) = gcm_cipher(hkdf, info)?;
  cipher.encrypt((&*nonce).into(), Payload { msg: plaintext, aad }).ok()
}

/// Decrypts under AES-256-GCM keyed by HKDF-SHA256, or `None` unless the
/// ciphertext and `aad` authenticate.
#[cfg(any(feature = "bls24", feature = "hke"))]
pub(crate) fn decrypt_gcm_hkdfsha256(
  hkdf: &Hkdf<Sha256>,
  info: &[&[u8]],
  ciphertext: &[u8],
  aad: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
  let (cipher, nonce) = gcm_cipher(hkdf, info)?;
  let plaintext = cipher
    .decrypt((&*nonce).into(), Payload { msg: ciphertext, aad })
    .ok()?;
  Some(Zeroizing::new(plaintext))
}

#[cfg(all(test, any(feature = "bls", feature = "ecdsa")))]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;

  use dash_dev::rng::SeededRng;
  use dash_dev::{vec_from_hex, Corpus, WycheExpected};
  use rand_core::Rng;
  use rstest::rstest;
  use serde::Deserialize;

  use core::array::from_fn;

  #[derive(Deserialize)]
  struct Group {
    #[serde(rename = "keySize")]
    key_size: usize,
    tests: Vec<Case>,
  }

  #[derive(Deserialize)]
  struct Case {
    #[serde(rename = "tcId")]
    tc_id: u32,
    key: String,
    iv: String,
    msg: String,
    ct: String,
    result: WycheExpected,
  }

  fn key_and_iv() -> ([u8; AES_KEY_LEN], [u8; AES_BLOCK_LEN]) {
    let mut rng = SeededRng(1);
    let mut byte = || rng.next_u32().to_le_bytes()[0];
    (from_fn(|_| byte()), from_fn(|_| byte()))
  }

  #[rstest]
  #[case::empty(vec![])]
  #[case::one_block(vec![0x11; 16])]
  #[case::many_blocks(vec![0x22; 64])]
  #[cfg(feature = "bls")]
  fn cbc_roundtrips(#[case] plaintext: Vec<u8>) {
    let (key, iv) = key_and_iv();
    let ciphertext = encrypt_cbc(&key, &iv, &plaintext).unwrap();
    assert_eq!(*decrypt_cbc(&key, &iv, &ciphertext).unwrap(), plaintext);
  }

  /// Identical plaintext blocks must not encrypt alike.
  #[rstest]
  #[cfg(feature = "bls")]
  fn cbc_chains_ciphertext_blocks() {
    let (key, iv) = key_and_iv();
    let ciphertext = encrypt_cbc(&key, &iv, &[0x11u8; 32]).unwrap();
    assert_ne!(ciphertext[..AES_BLOCK_LEN], ciphertext[AES_BLOCK_LEN..]);
  }

  /// Neither direction may silently truncate a partial trailing block.
  #[rstest]
  #[case::one_over(17)]
  #[case::under_a_block(15)]
  #[cfg(feature = "bls")]
  fn cbc_rejects_a_partial_trailing_block(#[case] len: usize) {
    let (key, iv) = key_and_iv();
    let input = vec![0x11u8; len];
    assert!(encrypt_cbc(&key, &iv, &input).is_none());
    assert!(decrypt_cbc(&key, &iv, &input).is_none());
  }

  /// Every AES-256 case. A valid case encrypts and decrypts, and an invalid
  /// one carries padding that decryption refuses.
  #[rstest]
  #[cfg(feature = "ecdsa")]
  fn wycheproof_pkcs7() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "aes_cbc_pkcs5");
    let mut seen = 0;
    for group in corpus.vectors::<Group>("testGroups") {
      if group.key_size != 8 * AES_KEY_LEN {
        continue;
      }
      for case in group.tests {
        let key = vec_from_hex(&case.key).try_into().unwrap();
        let iv = vec_from_hex(&case.iv).try_into().unwrap();
        let (msg, ct) = (vec_from_hex(&case.msg), vec_from_hex(&case.ct));
        match decrypt_cbcpkcs7(&key, &iv, &ct) {
          Some(pt) => {
            assert_ne!(case.result, WycheExpected::Invalid, "tcId {}", case.tc_id);
            assert_eq!(*pt, msg, "tcId {}", case.tc_id);
            assert_eq!(encrypt_cbcpkcs7(&key, &iv, &msg), ct, "tcId {}", case.tc_id);
          }
          None => assert_ne!(case.result, WycheExpected::Valid, "tcId {}", case.tc_id),
        }
        seen += 1;
      }
    }
    assert!(seen > 0);
  }

  #[rstest]
  #[case::empty(0)]
  #[case::under_a_block(15)]
  #[case::one_block(16)]
  #[case::one_over(17)]
  #[cfg(feature = "ecdsa")]
  fn pkcs7_roundtrips_and_always_pads(#[case] len: usize) {
    let (key, iv) = key_and_iv();
    let plaintext = vec![0x11u8; len];
    let ciphertext = encrypt_cbcpkcs7(&key, &iv, &plaintext);
    assert_eq!(ciphertext.len(), (len / AES_BLOCK_LEN + 1) * AES_BLOCK_LEN);
    assert_eq!(*decrypt_cbcpkcs7(&key, &iv, &ciphertext).unwrap(), plaintext);
  }

  /// Padding of zero, padding past a block, and a pad byte unlike the final
  /// byte.
  #[rstest]
  #[case::zero(&[0u8; 16])]
  #[case::past_a_block(&[17u8; 16])]
  #[case::mismatched(&[[1u8; 14].as_slice(), &[1, 2]].concat())]
  #[cfg(feature = "ecdsa")]
  fn pkcs7_rejects_bad_padding(#[case] padded: &[u8]) {
    let (key, iv) = key_and_iv();
    let ciphertext = encrypt_cbc_blocks(&key, &iv, padded);
    assert!(decrypt_cbcpkcs7(&key, &iv, &ciphertext).is_none());
    assert!(decrypt_cbcpkcs7(&key, &iv, &[]).is_none());
  }
}
