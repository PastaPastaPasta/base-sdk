//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Ephemeral-static AES-256-GCM envelopes over BLS24-509.

#[cfg(feature = "codec")]
use super::bls24_bytes::BLS24_MAX_ENVELOPE_LEN;
use super::bls24_bytes::{check_envelope, check_multi_envelope, Bls24EsEnvelopeBytes, Bls24EsMultiEnvelopeBytes};
use super::bls24_bytes::{Bls24Shared, BLS24_MAX_MULTI_RECIPIENTS, BLS24_TAG_LEN};
use crate::aes::{decrypt_gcm_hkdfsha256, encrypt_gcm_hkdfsha256, STACK_WIPE_LEN};
use crate::bls24::{Bls24Error, Bls24PkBytes, Bls24PublicKey, Bls24SecretKey, BLS24_PK_LEN};
use crate::prelude::*;

#[cfg(feature = "codec")]
use dash_num::Hash256;
#[cfg(feature = "codec")]
use dash_types::dlgt_codec;
#[cfg(feature = "codec")]
use dash_types::type_id::TypeId;
use dash_types::{qtypestr, type_cvrt};
use hkdf::Hkdf;
use rand_core::CryptoRng;
use sha2::Sha256;
use zeroize::{zeroize_stack, Zeroizing};

use core::any::type_name;
use core::fmt::{Debug, Formatter, Result as FmtResult};

/// HKDF-SHA256 info string, which versions the envelope.
const LABEL: &[u8] = b"BLS24-509-envelope/aes256gcm/v1";

/// The HKDF state of one shared point.
fn hkdf(shared: &Bls24Shared) -> Hkdf<Sha256> {
  let hkdf = hkdf_extracted(shared);
  zeroize_stack::<STACK_WIPE_LEN>();
  hkdf
}

/// Extracts out of line, so that `zeroize_stack` reaches the HMAC
/// temporaries the shared point passes through.
#[inline(never)]
fn hkdf_extracted(shared: &Bls24Shared) -> Hkdf<Sha256> {
  Hkdf::<Sha256>::new(None, shared.as_bytes())
}

/// The big-endian recipient index the key and nonce are bound to.
///
/// # Errors
///
/// Returns `IndexTooLarge` at or above [`BLS24_MAX_MULTI_RECIPIENTS`].
fn index_bytes(index: usize) -> Result<[u8; 4], Bls24Error> {
  if index >= BLS24_MAX_MULTI_RECIPIENTS {
    return Err(Bls24Error::IndexTooLarge);
  }
  u32::try_from(index)
    .map(u32::to_be_bytes)
    .map_err(|_| Bls24Error::IndexTooLarge)
}

/// Encrypts to recipient `index`, binding the index and both keys.
///
/// # Errors
///
/// Returns `IndexTooLarge` past the recipient bound, and `EnvelopeTooLarge`
/// when the plaintext is too long for AES-256-GCM.
fn seal(
  eph_sk: &Bls24SecretKey,
  eph_pk: &[u8; BLS24_PK_LEN],
  recipient: &Bls24PublicKey,
  index: usize,
  plaintext: &[u8],
  aad: &[u8],
) -> Result<Vec<u8>, Bls24Error> {
  let index = index_bytes(index)?;
  let shared = eph_sk.dh_exchange(recipient)?;
  let info: [&[u8]; 4] = [LABEL, &index, eph_pk, &recipient.to_bytes()];
  encrypt_gcm_hkdfsha256(&hkdf(&shared), &info, plaintext, aad).ok_or(Bls24Error::EnvelopeTooLarge)
}

/// Decrypts as recipient `index`, the inverse of [`seal`].
///
/// # Errors
///
/// Returns `IndexTooLarge` past the recipient bound, and `DecryptFailed`
/// unless the ciphertext and `aad` authenticate.
fn open(
  sk: &Bls24SecretKey,
  eph_pk: &Bls24PublicKey,
  index: usize,
  ciphertext: &[u8],
  aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Bls24Error> {
  let index = index_bytes(index)?;
  let shared = sk.dh_exchange(eph_pk)?;
  let info: [&[u8]; 4] = [LABEL, &index, &eph_pk.to_bytes(), &sk.public_key().to_bytes()];
  decrypt_gcm_hkdfsha256(&hkdf(&shared), &info, ciphertext, aad).ok_or(Bls24Error::DecryptFailed)
}

/// An envelope of AES-256-GCM ciphertext under an ephemeral key.
#[cfg_attr(
  all(feature = "codec", feature = "serde"),
  derive(::serde::Serialize, ::serde::Deserialize),
  serde(into = "Bls24EsEnvelopeBytes", try_from = "Bls24EsEnvelopeBytes")
)]
#[cfg_attr(feature = "codec", derive(TypeId))]
#[derive(Clone, Eq, Hash, PartialEq)]
pub struct Bls24EsEnvelope {
  ephemeral_pk: Bls24PublicKey,
  ciphertext: Vec<u8>,
}

#[cfg(feature = "codec")]
dlgt_codec!(Bls24EsEnvelope => Bls24EsEnvelopeBytes, Hash256, Bls24Error, BLS24_MAX_ENVELOPE_LEN);

impl Bls24EsEnvelope {
  /// Constructs from an ephemeral key and a ciphertext.
  ///
  /// # Errors
  ///
  /// Returns `InvalidCiphertextLength` when the ciphertext is shorter than a
  /// [`BLS24_TAG_LEN`]-byte tag, and `EnvelopeTooLarge` when the envelope
  /// would encode to more than
  /// [`BLS24_MAX_ENVELOPE_LEN`](super::BLS24_MAX_ENVELOPE_LEN) bytes.
  pub fn new(ephemeral_pk: Bls24PublicKey, ciphertext: Vec<u8>) -> Result<Self, Bls24Error> {
    if ciphertext.len() < BLS24_TAG_LEN {
      return Err(Bls24Error::InvalidCiphertextLength);
    }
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
  pub fn ephemeral_pk(&self) -> &Bls24PublicKey {
    &self.ephemeral_pk
  }
}

impl Debug for Bls24EsEnvelope {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    qtypestr(f, type_name::<Self>())?;
    write!(f, "(ciphertext_len={})", self.ciphertext.len())
  }
}

type_cvrt!(From<Bls24EsEnvelope> for Bls24EsEnvelopeBytes, |envelope| {
  Self {
    ephemeral_pk: Bls24PkBytes::from(&envelope.ephemeral_pk),
    ciphertext: envelope.ciphertext.clone(),
  }
});

type_cvrt!(TryFrom<Bls24EsEnvelopeBytes> for Bls24EsEnvelope, Bls24Error, |bytes| {
  Self::new(
    Bls24PublicKey::from_bytes(bytes.ephemeral_pk().as_bytes())?,
    bytes.ciphertext().to_vec(),
  )
});

impl Bls24EsEnvelopeBytes {
  /// Validates the ephemeral key and the ciphertext length.
  ///
  /// # Errors
  ///
  /// Returns `InvalidPublicKey` when the ephemeral key is not a valid point,
  /// or `InvalidCiphertextLength` when the ciphertext is shorter than a
  /// [`BLS24_TAG_LEN`]-byte tag.
  pub fn to(&self) -> Result<Bls24EsEnvelope, Bls24Error> {
    Bls24EsEnvelope::try_from(self)
  }
}

/// One ciphertext per recipient under an ephemeral key.
#[cfg_attr(
  all(feature = "codec", feature = "serde"),
  derive(::serde::Serialize, ::serde::Deserialize),
  serde(into = "Bls24EsMultiEnvelopeBytes", try_from = "Bls24EsMultiEnvelopeBytes")
)]
#[cfg_attr(feature = "codec", derive(TypeId))]
#[derive(Clone, Eq, Hash, PartialEq)]
pub struct Bls24EsMultiEnvelope {
  ephemeral_pk: Bls24PublicKey,
  ciphertexts: Vec<Vec<u8>>,
}

#[cfg(feature = "codec")]
dlgt_codec!(Bls24EsMultiEnvelope => Bls24EsMultiEnvelopeBytes, Hash256, Bls24Error, BLS24_MAX_ENVELOPE_LEN);

impl Bls24EsMultiEnvelope {
  /// Constructs from an ephemeral key and one ciphertext per recipient.
  ///
  /// # Errors
  ///
  /// Returns `IndexTooLarge` when there are more recipients than
  /// [`BLS24_MAX_MULTI_RECIPIENTS`], `EnvelopeTooLarge` when the envelope
  /// would encode to more than
  /// [`BLS24_MAX_ENVELOPE_LEN`](super::BLS24_MAX_ENVELOPE_LEN) bytes, and
  /// `InvalidCiphertextLength` when a ciphertext is shorter than a
  /// [`BLS24_TAG_LEN`]-byte tag.
  pub fn new(ephemeral_pk: Bls24PublicKey, ciphertexts: Vec<Vec<u8>>) -> Result<Self, Bls24Error> {
    check_multi_envelope(ciphertexts.iter().map(Vec::len))?;
    if ciphertexts.iter().any(|ciphertext| ciphertext.len() < BLS24_TAG_LEN) {
      return Err(Bls24Error::InvalidCiphertextLength);
    }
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
  pub fn ephemeral_pk(&self) -> &Bls24PublicKey {
    &self.ephemeral_pk
  }

  /// Lift recipient `index`'s ciphertext out as a standalone envelope.
  ///
  /// The ciphertext stays bound to its index, so decryption still takes the
  /// original recipient index.
  pub fn to_envelope(&self, index: usize) -> Option<Bls24EsEnvelope> {
    Some(Bls24EsEnvelope {
      ephemeral_pk: self.ephemeral_pk,
      ciphertext: self.ciphertexts.get(index)?.clone(),
    })
  }
}

impl Debug for Bls24EsMultiEnvelope {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    qtypestr(f, type_name::<Self>())?;
    write!(f, "(ciphertext_count={})", self.ciphertexts.len())
  }
}

type_cvrt!(From<Bls24EsMultiEnvelope> for Bls24EsMultiEnvelopeBytes, |multi| {
  Self {
    ephemeral_pk: Bls24PkBytes::from(&multi.ephemeral_pk),
    ciphertexts: multi.ciphertexts.clone(),
  }
});

type_cvrt!(TryFrom<Bls24EsMultiEnvelopeBytes> for Bls24EsMultiEnvelope, Bls24Error, |bytes| {
  Self::new(
    Bls24PublicKey::from_bytes(bytes.ephemeral_pk().as_bytes())?,
    bytes.ciphertexts().to_vec(),
  )
});

impl Bls24EsMultiEnvelopeBytes {
  /// Validates the ephemeral key and the ciphertext lengths.
  ///
  /// # Errors
  ///
  /// Returns `InvalidPublicKey` when the ephemeral key is not a valid point,
  /// or `InvalidCiphertextLength` when a ciphertext is shorter than a
  /// [`BLS24_TAG_LEN`]-byte tag.
  pub fn to(&self) -> Result<Bls24EsMultiEnvelope, Bls24Error> {
    Bls24EsMultiEnvelope::try_from(self)
  }
}

impl Bls24PublicKey {
  /// Encrypt one envelope for this recipient, authenticating `aad` alongside
  /// it.
  ///
  /// The envelope decrypts at recipient index 0 through
  /// [`Bls24SecretKey::decrypt_es_aes256gcm_hkdfsha256`]. It encodes to at
  /// most [`BLS24_MAX_ENVELOPE_LEN`](super::BLS24_MAX_ENVELOPE_LEN) bytes,
  /// ephemeral key, length prefix and [`BLS24_TAG_LEN`]-byte tag included.
  ///
  /// # Errors
  ///
  /// Returns `EnvelopeTooLarge` when the envelope would encode to more than
  /// [`BLS24_MAX_ENVELOPE_LEN`](super::BLS24_MAX_ENVELOPE_LEN) bytes.
  pub fn encrypt_es_aes256gcm_hkdfsha256(
    &self,
    plaintext: &[u8],
    aad: &[u8],
    rng: &mut impl CryptoRng,
  ) -> Result<Bls24EsEnvelope, Bls24Error> {
    check_envelope(plaintext.len().saturating_add(BLS24_TAG_LEN))?;
    let eph_sk = Bls24SecretKey::generate(rng);
    let eph_pk = eph_sk.public_key();
    let ciphertext = seal(&eph_sk, &eph_pk.to_bytes(), self, 0, plaintext, aad)?;
    Bls24EsEnvelope::new(eph_pk, ciphertext)
  }

  /// Encrypt one plaintext per recipient under a single ephemeral key,
  /// authenticating `aad` alongside each.
  ///
  /// Recipient `i`'s ciphertext is bound to index `i`, so a recipient listed
  /// twice gets two keys. Each decrypts through
  /// [`Bls24SecretKey::decrypt_multi_es_aes256gcm_hkdfsha256`]. The message
  /// encodes to at most
  /// [`BLS24_MAX_ENVELOPE_LEN`](super::BLS24_MAX_ENVELOPE_LEN) bytes, ephemeral
  /// key, length prefixes and a [`BLS24_TAG_LEN`]-byte tag per recipient
  /// included.
  ///
  /// # Errors
  ///
  /// Returns `CountMismatch` on differing plaintext and recipient counts,
  /// `IndexTooLarge` above [`BLS24_MAX_MULTI_RECIPIENTS`] recipients, and
  /// `EnvelopeTooLarge` when the message would encode to more than
  /// [`BLS24_MAX_ENVELOPE_LEN`](super::BLS24_MAX_ENVELOPE_LEN) bytes.
  pub fn encrypt_multi_es_aes256gcm_hkdfsha256(
    recipients: &[&Self],
    plaintexts: &[&[u8]],
    aad: &[u8],
    rng: &mut impl CryptoRng,
  ) -> Result<Bls24EsMultiEnvelope, Bls24Error> {
    if plaintexts.len() != recipients.len() {
      return Err(Bls24Error::CountMismatch);
    }
    check_multi_envelope(
      plaintexts
        .iter()
        .map(|plaintext| plaintext.len().saturating_add(BLS24_TAG_LEN)),
    )?;

    let eph_sk = Bls24SecretKey::generate(rng);
    let eph_pk = eph_sk.public_key();
    let eph_pk_bytes = eph_pk.to_bytes();
    let ciphertexts = recipients
      .iter()
      .zip(plaintexts)
      .enumerate()
      .map(|(index, (recipient, plaintext))| seal(&eph_sk, &eph_pk_bytes, recipient, index, plaintext, aad))
      .collect::<Result<Vec<_>, _>>()?;
    Bls24EsMultiEnvelope::new(eph_pk, ciphertexts)
  }
}

impl Bls24SecretKey {
  /// Decrypt one envelope, checking `aad` alongside it.
  ///
  /// `index` is 0 for a standalone envelope, or the original recipient index
  /// for one lifted out of a multi-recipient message.
  ///
  /// # Errors
  ///
  /// Returns `IndexTooLarge` at or above [`BLS24_MAX_MULTI_RECIPIENTS`],
  /// `InvalidSecretKey` when this key was zeroized, and `DecryptFailed` when
  /// the envelope was not encrypted to this key at `index` with this `aad`, or
  /// was altered.
  pub fn decrypt_es_aes256gcm_hkdfsha256(
    &self,
    envelope: &Bls24EsEnvelope,
    index: usize,
    aad: &[u8],
  ) -> Result<Zeroizing<Vec<u8>>, Bls24Error> {
    open(self, envelope.ephemeral_pk(), index, envelope.ciphertext(), aad)
  }

  /// Decrypt one recipient's ciphertext out of a multi-recipient envelope,
  /// checking `aad` alongside it.
  ///
  /// # Errors
  ///
  /// Returns `IndexOutOfRange` when the message holds no ciphertext at `index`,
  /// and otherwise as [`Self::decrypt_es_aes256gcm_hkdfsha256`].
  pub fn decrypt_multi_es_aes256gcm_hkdfsha256(
    &self,
    multi: &Bls24EsMultiEnvelope,
    index: usize,
    aad: &[u8],
  ) -> Result<Zeroizing<Vec<u8>>, Bls24Error> {
    let ciphertext = multi.ciphertexts().get(index).ok_or(Bls24Error::IndexOutOfRange)?;
    open(self, multi.ephemeral_pk(), index, ciphertext, aad)
  }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::tests::bls24::SEEDS;

  use dash_dev::rng::SeededRng;
  use hex_conservative::hex;
  use rstest::rstest;

  fn keys() -> [Bls24SecretKey; 3] {
    SEEDS.map(|seed| Bls24SecretKey::from_ikm(&seed).unwrap())
  }

  fn encrypt(sk: &Bls24SecretKey, plaintext: &[u8]) -> Bls24EsEnvelope {
    let pk = sk.public_key();
    pk.encrypt_es_aes256gcm_hkdfsha256(plaintext, b"aad", &mut SeededRng(1))
      .unwrap()
  }

  fn encrypt_multi(recipients: &[&Bls24PublicKey], plaintexts: &[&[u8]]) -> Result<Bls24EsMultiEnvelope, Bls24Error> {
    Bls24PublicKey::encrypt_multi_es_aes256gcm_hkdfsha256(recipients, plaintexts, b"aad", &mut SeededRng(2))
  }

  #[rstest]
  #[case::empty(0)]
  #[case::partial_block(17)]
  fn envelope_opens_for_its_recipient_only(#[case] len: usize) {
    let [sk, other, _] = keys();
    let plaintext = vec![0x11; len];
    let envelope = encrypt(&sk, &plaintext);
    assert_eq!(envelope.ciphertext().len(), len + BLS24_TAG_LEN);
    assert_eq!(
      *sk.decrypt_es_aes256gcm_hkdfsha256(&envelope, 0, b"aad").unwrap(),
      plaintext
    );
    assert_eq!(
      other.decrypt_es_aes256gcm_hkdfsha256(&envelope, 0, b"aad"),
      Err(Bls24Error::DecryptFailed)
    );
  }

  /// The index, the `aad`, the ciphertext and the ephemeral key each bind.
  #[rstest]
  fn envelope_refuses_every_other_binding() {
    let [sk, _, eph] = keys();
    let envelope = encrypt(&sk, b"msg");
    let mut tampered = envelope.ciphertext().to_vec();
    tampered[0] ^= 1;
    let cases = [
      (envelope.clone(), 1, b"aad".as_slice()),
      (envelope.clone(), 0, b"aab".as_slice()),
      (
        Bls24EsEnvelope::new(*envelope.ephemeral_pk(), tampered).unwrap(),
        0,
        b"aad".as_slice(),
      ),
      (
        Bls24EsEnvelope::new(eph.public_key(), envelope.ciphertext().to_vec()).unwrap(),
        0,
        b"aad".as_slice(),
      ),
    ];
    for (envelope, index, aad) in cases {
      assert_eq!(
        sk.decrypt_es_aes256gcm_hkdfsha256(&envelope, index, aad),
        Err(Bls24Error::DecryptFailed)
      );
    }
  }

  /// Pinned so that neither the key schedule nor the cipher drifts.
  #[rstest]
  #[case::first(0, hex!("b9a7cac4e72ab9e8841ea5bcaea8f4d244fe90"))]
  #[case::second(1, hex!("7a61906ff61a444c24a30098dd562bd5c0b986"))]
  fn seal_matches_pinned_ciphertexts(#[case] index: usize, #[case] ciphertext: [u8; 19]) {
    let [sk, _, eph] = keys();
    let eph_pk = eph.public_key();
    let sealed = seal(&eph, &eph_pk.to_bytes(), &sk.public_key(), index, b"msg", b"aad").unwrap();
    assert_eq!(sealed, ciphertext);
    let envelope = Bls24EsEnvelope::new(eph_pk, sealed).unwrap();
    assert_eq!(
      *sk.decrypt_es_aes256gcm_hkdfsha256(&envelope, index, b"aad").unwrap(),
      b"msg"
    );
  }

  /// A recipient listed twice gets a ciphertext per index, each opening only
  /// at its own, whole or lifted out.
  #[rstest]
  fn multi_opens_each_recipient_at_its_index() {
    let [a, b, _] = keys();
    let (pa, pb) = (a.public_key(), b.public_key());
    let plaintexts: [&[u8]; 3] = [b"first", b"second", b"first"];
    let multi = encrypt_multi(&[&pa, &pb, &pa], &plaintexts).unwrap();
    assert_ne!(multi.ciphertexts()[0], multi.ciphertexts()[2]);

    for (index, (sk, plaintext)) in [&a, &b, &a].into_iter().zip(plaintexts).enumerate() {
      let lifted = multi.to_envelope(index).unwrap();
      assert_eq!(
        *sk.decrypt_multi_es_aes256gcm_hkdfsha256(&multi, index, b"aad").unwrap(),
        plaintext
      );
      assert_eq!(
        *sk.decrypt_es_aes256gcm_hkdfsha256(&lifted, index, b"aad").unwrap(),
        plaintext
      );
    }
    let lifted = multi.to_envelope(2).unwrap();
    assert_eq!(
      a.decrypt_es_aes256gcm_hkdfsha256(&lifted, 0, b"aad"),
      Err(Bls24Error::DecryptFailed)
    );
    assert_eq!(
      a.decrypt_multi_es_aes256gcm_hkdfsha256(&multi, 1, b"aad"),
      Err(Bls24Error::DecryptFailed)
    );
    assert_eq!(
      a.decrypt_multi_es_aes256gcm_hkdfsha256(&multi, 3, b"aad"),
      Err(Bls24Error::IndexOutOfRange)
    );
    assert_eq!(multi.to_envelope(3), None);
  }

  #[rstest]
  #[case::at_bound(BLS24_MAX_MULTI_RECIPIENTS, true)]
  #[case::past_bound(BLS24_MAX_MULTI_RECIPIENTS + 1, false)]
  fn multi_holds_at_most_the_bound(#[case] count: usize, #[case] accepted: bool) {
    let pk = keys()[0].public_key();
    let ciphertexts = vec![vec![0; BLS24_TAG_LEN]; count];
    assert_eq!(Bls24EsMultiEnvelope::new(pk, ciphertexts).is_ok(), accepted);
  }

  /// A ciphertext shorter than its tag holds no message, so neither envelope
  /// takes one.
  #[rstest]
  #[case::empty(0, Some(Bls24Error::InvalidCiphertextLength))]
  #[case::short(BLS24_TAG_LEN - 1, Some(Bls24Error::InvalidCiphertextLength))]
  #[case::tag(BLS24_TAG_LEN, None)]
  fn envelopes_need_a_tag(#[case] len: usize, #[case] fault: Option<Bls24Error>) {
    let pk = keys()[0].public_key();
    assert_eq!(Bls24EsEnvelope::new(pk, vec![0; len]).err(), fault);
    let ciphertexts = vec![vec![0; BLS24_TAG_LEN], vec![0; len]];
    assert_eq!(Bls24EsMultiEnvelope::new(pk, ciphertexts).err(), fault);
  }

  #[rstest]
  #[case::unpaired(1, 0, Bls24Error::CountMismatch)]
  #[case::past_bound(
    BLS24_MAX_MULTI_RECIPIENTS + 1,
    BLS24_MAX_MULTI_RECIPIENTS + 1,
    Bls24Error::IndexTooLarge
  )]
  fn encrypt_multi_refuses_unpaired_or_excess_recipients(
    #[case] recipients: usize,
    #[case] plaintexts: usize,
    #[case] fault: Bls24Error,
  ) {
    let pk = keys()[0].public_key();
    let encrypted = encrypt_multi(&vec![&pk; recipients], &vec![b"".as_slice(); plaintexts]);
    assert_eq!(encrypted.err(), Some(fault));
  }

  #[rstest]
  #[case::last(BLS24_MAX_MULTI_RECIPIENTS - 1, Bls24Error::DecryptFailed)]
  #[case::past(BLS24_MAX_MULTI_RECIPIENTS, Bls24Error::IndexTooLarge)]
  fn decrypt_bounds_the_index(#[case] index: usize, #[case] fault: Bls24Error) {
    let [sk, ..] = keys();
    let envelope = encrypt(&sk, b"msg");
    assert_eq!(sk.decrypt_es_aes256gcm_hkdfsha256(&envelope, index, b"aad"), Err(fault));
  }

  #[cfg(feature = "codec")]
  #[rstest]
  fn codec_refuses_an_invalid_ephemeral_key() {
    use dash_types::codec::BaseCodec;

    let [sk, ..] = keys();
    let envelope = encrypt(&sk, b"msg");
    let image = Bls24EsEnvelopeBytes::from(&envelope).to_bytes();
    assert_eq!(Bls24EsEnvelope::decode(&mut image.as_slice()).unwrap(), envelope);
    let pk = sk.public_key();
    let multi = encrypt_multi(&[&pk], &[b"msg"]).unwrap();
    let image = Bls24EsMultiEnvelopeBytes::from(&multi).to_bytes();
    assert_eq!(Bls24EsMultiEnvelope::decode(&mut image.as_slice()).unwrap(), multi);

    let null = Bls24PkBytes::from_bytes([0; BLS24_PK_LEN]);
    let bytes = Bls24EsEnvelopeBytes::new(null, envelope.ciphertext().to_vec()).unwrap();
    assert_eq!(bytes.to(), Err(Bls24Error::InvalidPublicKey));
    let bytes = Bls24EsMultiEnvelopeBytes::new(null, multi.ciphertexts().to_vec()).unwrap();
    assert_eq!(bytes.to(), Err(Bls24Error::InvalidPublicKey));
  }

  /// A plaintext filling the bound seals into an image of exactly the bound,
  /// which both decoders read back. A byte more is refused.
  #[cfg(feature = "codec")]
  #[rstest]
  fn seal_fills_at_most_the_bound() {
    use bitcoin_consensus_encoding::decode_from_slice;
    use dash_types::codec::BaseCodec;

    let [sk, ..] = keys();
    let pk = sk.public_key();
    let wide = Bls24EsEnvelopeBytes::from(encrypt(&sk, &[0x11; 0x1_0000])).to_bytes();
    let mut plaintext = vec![0x11; 0x1_0000 + BLS24_MAX_ENVELOPE_LEN - wide.len()];
    let envelope = encrypt(&sk, &plaintext);
    let image = Bls24EsEnvelopeBytes::from(&envelope).to_bytes();
    assert_eq!(image.len(), BLS24_MAX_ENVELOPE_LEN);
    assert_eq!(Bls24EsEnvelope::decode(&mut image.as_slice()).unwrap(), envelope);
    assert_eq!(decode_from_slice::<Bls24EsEnvelope>(&image).unwrap(), envelope);
    // A failing `assert_eq!` would print 32 MiB.
    assert!(*sk.decrypt_es_aes256gcm_hkdfsha256(&envelope, 0, b"aad").unwrap() == plaintext);

    plaintext.push(0x11);
    let refused = pk.encrypt_es_aes256gcm_hkdfsha256(&plaintext, b"aad", &mut SeededRng(3));
    assert_eq!(refused.err(), Some(Bls24Error::EnvelopeTooLarge));
    let ciphertext = [envelope.ciphertext(), &[0]].concat();
    assert_eq!(
      Bls24EsEnvelope::new(pk, ciphertext).err(),
      Some(Bls24Error::EnvelopeTooLarge)
    );
  }

  /// As for one recipient, with the count prefix and a tag per recipient.
  #[cfg(feature = "codec")]
  #[rstest]
  fn seal_multi_fills_at_most_the_bound() {
    use bitcoin_consensus_encoding::decode_from_slice;
    use dash_types::codec::BaseCodec;

    let [sk, ..] = keys();
    let pk = sk.public_key();
    let wide = encrypt_multi(&[&pk, &pk], &[b"", &[0x11; 0x1_0000]]).unwrap();
    let wide = Bls24EsMultiEnvelopeBytes::from(wide).to_bytes();
    let mut plaintext = vec![0x11; 0x1_0000 + BLS24_MAX_ENVELOPE_LEN - wide.len()];
    let multi = encrypt_multi(&[&pk, &pk], &[b"", &plaintext]).unwrap();
    let image = Bls24EsMultiEnvelopeBytes::from(&multi).to_bytes();
    assert_eq!(image.len(), BLS24_MAX_ENVELOPE_LEN);
    assert_eq!(Bls24EsMultiEnvelope::decode(&mut image.as_slice()).unwrap(), multi);
    assert_eq!(decode_from_slice::<Bls24EsMultiEnvelope>(&image).unwrap(), multi);
    // A failing `assert_eq!` would print 32 MiB.
    assert!(*sk.decrypt_multi_es_aes256gcm_hkdfsha256(&multi, 1, b"aad").unwrap() == plaintext);

    plaintext.push(0x11);
    let refused = encrypt_multi(&[&pk, &pk], &[b"", &plaintext]);
    assert_eq!(refused.err(), Some(Bls24Error::EnvelopeTooLarge));
    let mut ciphertexts = multi.ciphertexts().to_vec();
    ciphertexts[1].push(0);
    assert_eq!(
      Bls24EsMultiEnvelope::new(pk, ciphertexts).err(),
      Some(Bls24Error::EnvelopeTooLarge)
    );
  }

  #[cfg(all(feature = "codec", feature = "serde"))]
  #[rstest]
  fn serde_roundtrips() {
    use dash_dev::assert_json_rt;

    let [sk, ..] = keys();
    let pk = sk.public_key();
    assert_json_rt(&encrypt(&sk, b"msg"));
    assert_json_rt(&encrypt_multi(&[&pk, &pk], &[b"first", b"second"]).unwrap());
  }
}
