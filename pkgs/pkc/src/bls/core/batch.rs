//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Core's `CBLSBatchVerifier` (`bls/bls_batchverifier.h`).

use super::{
  aggregate_public_keys_insecure, aggregate_signatures_insecure, mul_public_key_insecure, mul_signature_insecure,
  verify_insecure, verify_insecure_aggregated, BlsPkValue, BlsSigValue, BlsSkValue, BlsVerdict,
};
use crate::bls::{BlsSchemeKind, BlsValue, BLS_SK_LEN};
use crate::prelude::*;

#[cfg(feature = "codec")]
use dash_types::type_id::Unencodable;
use rand_core::CryptoRng;
use zeroize::Zeroizing;

/// `MakeBatchVerificationWeight(rng, N)` (`bls_batchverifier.h:18-27`): a
/// key whose low `N` bytes are the first `N` of a 32-byte draw from `rng`,
/// drawn again while all zero. `N` is 1 to 16, as Core asserts.
pub fn make_batch_verification_weight<const N: usize>(rng: &mut impl CryptoRng) -> BlsSkValue {
  const { assert!(N > 0 && N <= 16) };
  let mut draw = Zeroizing::new([0u8; 32]);
  let mut bytes = Zeroizing::new([0u8; BLS_SK_LEN]);
  while bytes.iter().all(|b| *b == 0) {
    rng.fill_bytes(draw.as_mut());
    bytes[BLS_SK_LEN - N..].copy_from_slice(&draw[..N]);
  }
  BlsSkValue::from_canonical(&bytes, BlsSchemeKind::Basic).unwrap_or_else(BlsValue::invalid)
}

/// A pushed message.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "codec", derive(Unencodable))]
struct Message {
  hash: [u8; 32],
  sig: BlsSigValue,
  pk: BlsPkValue,
  /// `sig` and `pk` times one [`make_batch_verification_weight`].
  weighted_sig: BlsSigValue,
  weighted_pk: BlsPkValue,
}

/// `CBLSBatchVerifier<SourceId, MessageId>`: signatures checked as one
/// aggregate, then per source and per message when the aggregate fails.
///
/// The aggregates take each signature and its key times one 16-byte weight
/// drawn at push; the per-message fallback checks them unweighted.
///
/// Message hashes are `uint256`s in their stored order, which Core's maps
/// order as these arrays order. Core reads the process-wide scheme flag at
/// verification; the verifier takes it at construction, as Core's callers
/// build one per batch.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "codec", derive(Unencodable))]
pub struct BlsBatchVerifier<S: Ord + Clone, M: Ord + Clone> {
  secure: bool,
  per_message_fallback: bool,
  sub_batch_size: usize,
  flag: BlsSchemeKind,
  messages: BTreeMap<M, Message>,
  by_source: BTreeMap<S, Vec<M>>,
  bad_sources: BTreeSet<S>,
  bad_messages: BTreeSet<M>,
}

impl<S: Ord + Clone, M: Ord + Clone> BlsBatchVerifier<S, M> {
  /// `CBLSBatchVerifier(secure, perMessageFallback, subBatchSize)`; a
  /// `sub_batch_size` of 0 never verifies on push.
  pub fn new(secure: bool, per_message_fallback: bool, sub_batch_size: usize, flag: BlsSchemeKind) -> Self {
    Self {
      secure,
      per_message_fallback,
      sub_batch_size,
      flag,
      messages: BTreeMap::new(),
      by_source: BTreeMap::new(),
      bad_sources: BTreeSet::new(),
      bad_messages: BTreeSet::new(),
    }
  }

  /// `PushMessage`. A repeated message id keeps its first message and
  /// weight, and the source still lists it. A new message's weight is drawn
  /// from `rng`. When the sub-batch size is reached, the messages are
  /// verified and cleared.
  ///
  /// Core asserts that both objects are valid; here an invalid one is not
  /// pushed and the call returns `false`.
  pub fn push_message(
    &mut self,
    source: S,
    id: M,
    hash: [u8; 32],
    sig: &BlsSigValue,
    pk: &BlsPkValue,
    rng: &mut impl CryptoRng,
  ) -> bool {
    if !sig.is_valid() || !pk.is_valid() {
      return false;
    }
    self.messages.entry(id.clone()).or_insert_with(|| {
      let weight = make_batch_verification_weight::<16>(rng);
      Message {
        hash,
        sig: sig.clone(),
        pk: pk.clone(),
        weighted_sig: mul_signature_insecure(sig, &weight),
        weighted_pk: mul_public_key_insecure(pk, &weight),
      }
    });
    self.by_source.entry(source).or_default().push(id);
    if self.sub_batch_size != 0 && self.messages.len() >= self.sub_batch_size {
      let _ = self.verify();
      self.clear_messages();
    }
    true
  }

  /// `ClearMessages`: drops the messages, keeping the bad sets.
  pub fn clear_messages(&mut self) {
    self.messages.clear();
    self.by_source.clear();
  }

  /// `GetUniqueSourceCount`.
  pub fn unique_source_count(&self) -> usize {
    self.by_source.len()
  }

  /// The sources found bad so far, Core's `badSources`.
  pub fn bad_sources(&self) -> &BTreeSet<S> {
    &self.bad_sources
  }

  /// The messages found bad so far, Core's `badMessages`; filled only with
  /// the per-message fallback.
  pub fn bad_messages(&self) -> &BTreeSet<M> {
    &self.bad_messages
  }

  /// Always `false`: every verification has Core's answer, so none is
  /// [`BlsVerdict::Unsupported`]. Kept with that variant until BL-400.
  pub fn unsupported(&self) -> bool {
    false
  }

  /// `Verify`: the whole batch, then, if it fails, each source in order,
  /// re-batched unless it is the only one, and each bad source's messages
  /// one by one with the per-message fallback. The messages are kept.
  ///
  /// Returns whether the whole batch passed.
  pub fn verify(&mut self) -> BlsVerdict {
    let whole = self.verify_batch(self.messages.keys());
    if !whole.is_valid() {
      let (sources, messages) = self.fall_back();
      self.bad_sources.extend(sources);
      self.bad_messages.extend(messages);
    }
    whole
  }

  /// `Verify`'s fallback: the bad sources and messages it finds.
  fn fall_back(&self) -> (Vec<S>, Vec<M>) {
    let mut bad_sources = Vec::new();
    let mut bad_messages: Vec<M> = Vec::new();
    for (source, ids) in &self.by_source {
      let mut valid = BlsVerdict::Invalid;
      if self.by_source.len() != 1 {
        valid = self.verify_batch(ids.iter());
      }
      if valid.is_valid() {
        continue;
      }
      bad_sources.push(source.clone());
      if !self.per_message_fallback {
        continue;
      }
      if let [id] = ids.as_slice() {
        bad_messages.push(id.clone());
        continue;
      }
      for id in ids {
        if self.bad_messages.contains(id) || bad_messages.contains(id) {
          continue;
        }
        let msg = &self.messages[id];
        if !verify_insecure(&msg.sig, &msg.pk, &msg.hash, self.flag).is_valid() {
          bad_messages.push(id.clone());
        }
      }
    }
    (bad_sources, bad_messages)
  }

  /// The messages `ids` name, grouped by hash, checked by the secure or the
  /// insecure batch.
  fn verify_batch<'a>(&'a self, ids: impl Iterator<Item = &'a M>) -> BlsVerdict {
    let mut by_hash: BTreeMap<[u8; 32], Vec<&M>> = BTreeMap::new();
    for id in ids {
      by_hash.entry(self.messages[id].hash).or_default().push(id);
    }
    if self.secure {
      self.verify_batch_secure(by_hash)
    } else {
      self.verify_batch_insecure(&by_hash)
    }
  }

  /// `VerifyBatchInsecure`: the weighted keys aggregated per hash, skipping
  /// message ids already taken, and every weighted signature aggregated.
  fn verify_batch_insecure(&self, by_hash: &BTreeMap<[u8; 32], Vec<&M>>) -> BlsVerdict {
    let mut sigs = Vec::new();
    let mut hashes = Vec::new();
    let mut pks = Vec::new();
    let mut dups = BTreeSet::new();
    for (hash, ids) in by_hash {
      let mut keys = Vec::new();
      for id in ids {
        if !dups.insert(*id) {
          continue;
        }
        let msg = &self.messages[*id];
        sigs.push(&msg.weighted_sig);
        keys.push(&msg.weighted_pk);
      }
      let agg = aggregate_public_keys_insecure(&keys);
      if !agg.is_valid() {
        continue;
      }
      hashes.push(*hash);
      pks.push(agg);
    }
    if hashes.is_empty() {
      return BlsVerdict::Valid;
    }
    let sig = aggregate_signatures_insecure(&sigs);
    verify_insecure_aggregated(&sig, &pks.iter().collect::<Vec<_>>(), &hashes, self.flag)
  }

  /// `VerifyBatchSecure`: rounds taking the last message of each hash until
  /// none is left, each round's weighted signatures checked as one.
  fn verify_batch_secure(&self, mut by_hash: BTreeMap<[u8; 32], Vec<&M>>) -> BlsVerdict {
    while !by_hash.is_empty() {
      let mut sigs = Vec::new();
      let mut hashes = Vec::new();
      let mut pks = Vec::new();
      let mut dups = BTreeSet::new();
      by_hash.retain(|hash, ids| {
        if let Some(id) = ids.pop() {
          if dups.insert(id) {
            let msg = &self.messages[id];
            hashes.push(*hash);
            pks.push(&msg.weighted_pk);
            sigs.push(&msg.weighted_sig);
          }
        }
        !ids.is_empty()
      });
      let sig = aggregate_signatures_insecure(&sigs);
      let verdict = verify_insecure_aggregated(&sig, &pks, &hashes, self.flag);
      if !verdict.is_valid() {
        return verdict;
      }
    }
    BlsVerdict::Valid
  }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::super::tests::TestRng;
  use super::super::{aggregate_signatures_insecure_pair, sub_signatures_insecure};
  use super::*;
  use crate::bls::{BlsScChia, BlsScIetf, BlsScheme, BlsSecretKey};
  use crate::tests::bls12::G1_OFF_SUBGROUP_CHIA;

  use rand_core::{Rng, TryCryptoRng, TryRng};
  use rstest::rstest;

  /// A [`TestRng`] whose first `.0` draws are `.1` zeros then `0xff`s, not
  /// taken from the stream.
  struct ZeroDraws(usize, usize, TestRng);

  impl TryRng for ZeroDraws {
    type Error = ::core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
      self.2.try_next_u32()
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
      self.2.try_next_u64()
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
      if self.0 == 0 {
        return self.2.try_fill_bytes(dst);
      }
      self.0 -= 1;
      let head = self.1.min(dst.len());
      dst[..head].fill(0);
      dst[head..].fill(0xff);
      Ok(())
    }
  }

  impl TryCryptoRng for ZeroDraws {}

  /// `MakeBatchVerificationWeight` (`bls_batchverifier.h:18-27`): the
  /// first `N` bytes of a 32-byte draw as the key's low bytes, drawn again
  /// while all zero.
  #[test]
  fn batch_verification_weights() {
    let flag = BlsSchemeKind::Basic;
    let mut draw = [0u8; 32];
    TestRng(7).fill_bytes(&mut draw);
    let w = make_batch_verification_weight::<8>(&mut TestRng(7));
    assert!(w.is_valid());
    assert_eq!(w.to_bytes(flag)[..24], [0u8; 24]);
    assert_eq!(w.to_bytes(flag)[24..], draw[..8]);
    let w = make_batch_verification_weight::<16>(&mut TestRng(7));
    assert_eq!(w.to_bytes(flag)[..16], [0u8; 16]);
    assert_eq!(w.to_bytes(flag)[16..], draw[..16]);
    let w = make_batch_verification_weight::<1>(&mut ZeroDraws(3, 32, TestRng(7)));
    assert_eq!(w.to_bytes(flag)[..31], [0u8; 31]);
    assert_eq!(w.to_bytes(flag)[31], draw[0]);
    // A draw is refused when the key's bytes are zero, though its tail is not.
    let w = make_batch_verification_weight::<8>(&mut ZeroDraws(2, 8, TestRng(7)));
    assert_eq!(w.to_bytes(flag)[24..], draw[..8]);
    let mut rng = TestRng(1);
    let a = make_batch_verification_weight::<16>(&mut rng);
    let b = make_batch_verification_weight::<16>(&mut rng);
    assert_ne!(a.to_bytes(flag), b.to_bytes(flag));
  }

  /// A message of `test/bls_tests.cpp`'s `AddMessage`: a fresh key's
  /// signature of `uint256(hash)`, or another key's when invalid.
  struct Msg {
    source: u32,
    id: u32,
    hash: [u8; 32],
    sig: BlsSigValue,
    pk: BlsPkValue,
    valid: bool,
  }

  fn key<S: BlsScheme>(seed: u32) -> BlsSecretKey<S> {
    let mut ikm = [0u8; 32];
    ikm[..4].copy_from_slice(&seed.to_le_bytes());
    BlsSecretKey::<S>::from_ikm(&ikm).unwrap()
  }

  fn add<S: BlsScheme>(msgs: &mut Vec<Msg>, source: u32, id: u32, hash: u8, valid: bool, kind: BlsSchemeKind) {
    let mut h = [0u8; 32];
    h[0] = hash;
    let sk = key::<S>(2 * id);
    let signer = if valid { key::<S>(2 * id) } else { key::<S>(2 * id + 1) };
    msgs.push(Msg {
      source,
      id,
      hash: h,
      sig: BlsSigValue::from_canonical(&signer.sign_digest(&h).to_bytes(), kind).unwrap(),
      pk: BlsPkValue::from_canonical(&sk.public_key().to_bytes(), kind).unwrap(),
      valid,
    });
  }

  /// `test/bls_tests.cpp`'s `AddCancellingMessages` (v24.0.0 #8016): two
  /// messages whose signatures are off by one error signature, added to the
  /// first and subtracted from the second. With `same_key` the second is
  /// signed with the first's key.
  fn add_cancelling<S: BlsScheme>(
    msgs: &mut Vec<Msg>,
    first: (u32, u32, u8),
    second: (u32, u32, u8),
    same_key: bool,
    kind: BlsSchemeKind,
  ) {
    add::<S>(msgs, first.0, first.1, first.2, true, kind);
    add::<S>(msgs, second.0, second.1, second.2, true, kind);
    let n = msgs.len();
    let (head, tail) = msgs.split_at_mut(n - 1);
    let (m1, m2) = (&mut head[n - 2], &mut tail[0]);
    if same_key {
      let sk = key::<S>(2 * first.1);
      m2.pk = m1.pk.clone();
      m2.sig = BlsSigValue::from_canonical(&sk.sign_digest(&m2.hash).to_bytes(), kind).unwrap();
    }
    let mut one = [0u8; 32];
    one[0] = 1;
    let error = BlsSigValue::from_canonical(&key::<S>(u32::MAX).sign_digest(&one).to_bytes(), kind).unwrap();
    m1.sig = aggregate_signatures_insecure_pair(&m1.sig, &error);
    m2.sig = sub_signatures_insecure(&m2.sig, &error);
    m1.valid = false;
    m2.valid = false;
  }

  /// `test/bls_tests.cpp`'s `Verify`: the bad sources are the invalid
  /// messages' sources, and the bad messages the invalid messages with the
  /// per-message fallback, none without.
  fn check(msgs: &[Msg], kind: BlsSchemeKind) {
    for (secure, per_message) in [(false, false), (true, false), (false, true), (true, true)] {
      let mut rng = TestRng(1);
      let mut verifier = BlsBatchVerifier::new(secure, per_message, 0, kind);
      for m in msgs {
        assert!(verifier.push_message(m.source, m.id, m.hash, &m.sig, &m.pk, &mut rng));
      }
      let all_valid = msgs.iter().all(|m| m.valid);
      assert_eq!(verifier.verify().is_valid(), all_valid);
      let bad_sources: BTreeSet<u32> = msgs.iter().filter(|m| !m.valid).map(|m| m.source).collect();
      let bad_messages: BTreeSet<u32> = msgs.iter().filter(|m| !m.valid && per_message).map(|m| m.id).collect();
      assert_eq!(
        verifier.bad_sources(),
        &bad_sources,
        "secure {secure} per-message {per_message}"
      );
      assert_eq!(
        verifier.bad_messages(),
        &bad_messages,
        "secure {secure} per-message {per_message}"
      );
      assert!(!verifier.unsupported());
    }
  }

  /// Core's `FuncBatchVerifier` (`test/bls_tests.cpp`, v24.0.0 #8016).
  fn func_batch_verifier<S: BlsScheme>(kind: BlsSchemeKind) {
    let mut msgs = Vec::new();
    for i in 1..=3 {
      add::<S>(&mut msgs, i, i, i as u8, true, kind);
    }
    check(&msgs, kind);
    for i in 4..=6 {
      add::<S>(&mut msgs, 4, i, i as u8, true, kind);
    }
    check(&msgs, kind);
    add::<S>(&mut msgs, 7, 7, 7, false, kind);
    check(&msgs, kind);
    add::<S>(&mut msgs, 8, 8, 7, true, kind);
    check(&msgs, kind);
    add::<S>(&mut msgs, 9, 9, 7, true, kind);
    check(&msgs, kind);

    msgs.clear();
    for (source, id) in [(1, 1), (1, 2), (1, 3), (2, 4), (2, 5), (2, 6)] {
      add::<S>(&mut msgs, source, id, 1, true, kind);
    }
    check(&msgs, kind);
    add::<S>(&mut msgs, 1, 7, 1, false, kind);
    check(&msgs, kind);

    msgs.clear();
    add::<S>(&mut msgs, 1, 1, 1, true, kind);
    add_cancelling::<S>(&mut msgs, (2, 2, 2), (2, 3, 3), false, kind);
    check(&msgs, kind);

    msgs.clear();
    add::<S>(&mut msgs, 1, 1, 1, true, kind);
    add_cancelling::<S>(&mut msgs, (2, 2, 2), (3, 3, 2), true, kind);
    check(&msgs, kind);
  }

  #[rstest]
  #[case::legacy(func_batch_verifier::<BlsScChia>, BlsSchemeKind::Legacy)]
  #[case::basic(func_batch_verifier::<BlsScIetf>, BlsSchemeKind::Basic)]
  fn cores_batch_verifier_test(#[case] assertion: fn(BlsSchemeKind), #[case] kind: BlsSchemeKind) {
    assertion(kind);
  }

  /// A repeated message id keeps its first message; the source still lists
  /// it, so a bad source is found whose own message was never verified.
  #[test]
  fn repeated_id_keeps_the_first_message() {
    let kind = BlsSchemeKind::Basic;
    let mut msgs = Vec::new();
    add::<BlsScIetf>(&mut msgs, 1, 1, 1, true, kind);
    add::<BlsScIetf>(&mut msgs, 2, 2, 2, false, kind);
    let mut rng = TestRng(1);
    let mut verifier = BlsBatchVerifier::new(false, true, 0, kind);
    verifier.push_message(1, 1u32, msgs[0].hash, &msgs[0].sig, &msgs[0].pk, &mut rng);
    verifier.push_message(2, 1u32, msgs[1].hash, &msgs[1].sig, &msgs[1].pk, &mut rng);
    assert_eq!(verifier.verify(), BlsVerdict::Valid);
    assert!(verifier.bad_sources().is_empty());
  }

  /// Invalid objects are not pushed (Core asserts), and a sub-batch
  /// verifies and clears on reaching its size, keeping the bad sets.
  #[test]
  fn push_refusals_and_sub_batches() {
    let kind = BlsSchemeKind::Basic;
    let mut msgs = Vec::new();
    add::<BlsScIetf>(&mut msgs, 1, 1, 1, false, kind);
    add::<BlsScIetf>(&mut msgs, 2, 2, 2, true, kind);
    let mut rng = TestRng(1);
    let mut verifier = BlsBatchVerifier::new(false, true, 2, kind);
    assert!(!verifier.push_message(1, 1u32, msgs[0].hash, &BlsSigValue::invalid(), &msgs[0].pk, &mut rng));
    assert!(verifier.push_message(1, 1u32, msgs[0].hash, &msgs[0].sig, &msgs[0].pk, &mut rng));
    assert_eq!(verifier.unique_source_count(), 1);
    assert!(verifier.bad_sources().is_empty());
    assert!(verifier.push_message(2, 2u32, msgs[1].hash, &msgs[1].sig, &msgs[1].pk, &mut rng));
    assert_eq!(verifier.unique_source_count(), 0);
    assert_eq!(verifier.bad_sources(), &BTreeSet::from([1]));
    assert_eq!(verifier.bad_messages(), &BTreeSet::from([1]));
  }

  /// Legacy messages under distinct hashes, the second carrying a key
  /// outside the G1 subgroup that did not sign it.
  fn exotic_messages() -> Vec<Msg> {
    let kind = BlsSchemeKind::Legacy;
    let exotic = BlsPkValue::from_canonical(&G1_OFF_SUBGROUP_CHIA, kind).unwrap();
    assert_eq!(exotic.point().map(|p| p.usable()), Some(None));
    let mut msgs = Vec::new();
    add::<BlsScChia>(&mut msgs, 1, 1, 1, true, kind);
    add::<BlsScChia>(&mut msgs, 2, 2, 2, true, kind);
    add::<BlsScChia>(&mut msgs, 3, 3, 3, true, kind);
    msgs[1].pk = exotic;
    msgs
  }

  /// Core's insecure batch adds the keys under each hash and verifies the
  /// aggregate; its secure batch verifies one message per hash in each
  /// round; either falls back per source, then per message
  /// (`bls_batchverifier.h:97-146,161-255`). The key outside the subgroup
  /// is paired through the engine at each step.
  #[rstest]
  #[case::insecure(false)]
  #[case::secure(true)]
  fn exotic_keys_are_answered(#[case] secure: bool) {
    let msgs = exotic_messages();
    let mut rng = TestRng(1);
    let mut verifier = BlsBatchVerifier::new(secure, true, 0, BlsSchemeKind::Legacy);
    for m in &msgs {
      assert!(verifier.push_message(m.source, m.id, m.hash, &m.sig, &m.pk, &mut rng));
    }
    assert_eq!(verifier.verify(), BlsVerdict::Invalid);
    assert_eq!(verifier.bad_sources(), &BTreeSet::from([2]));
    assert_eq!(verifier.bad_messages(), &BTreeSet::from([2]));
    assert!(!verifier.unsupported());
  }
}
