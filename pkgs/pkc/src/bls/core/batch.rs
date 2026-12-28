//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Core's `CBLSBatchVerifier` (`bls/bls_batchverifier.h`).

use super::{
  aggregate_public_keys_insecure, aggregate_signatures_insecure, hash_under, mul_public_key_insecure,
  mul_signature_insecure, sk_scalar, verify_insecure, verify_insecure_aggregated, verify_pairs, BlsPkElem, BlsPkValue,
  BlsSigElem, BlsSigValue, BlsSkValue, BlsVerdict, Fr, G1Operand, G2Operand, Operand,
};
use crate::bls::group::{G2Affine, G1, G2};
use crate::bls::{BlsSchemeKind, BlsValue, BLS_PK_LEN, BLS_SK_LEN};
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
  /// The [`make_batch_verification_weight`] both are multiplied by.
  weight: BlsSkValue,
}

impl Message {
  /// The signature and the key as a pairing takes them.
  fn operands(&self) -> (G2Operand, G1Operand) {
    (
      BlsSigElem::pairing_operand(&self.sig),
      BlsPkElem::pairing_operand(&self.pk),
    )
  }
}

/// `CBLSBatchVerifier<SourceId, MessageId>`: signatures checked as one
/// aggregate, then per source and per message when the aggregate fails.
///
/// The aggregates take each signature and its key times one 16-byte weight
/// drawn at push. The per-message fallback and a message alone are checked
/// unweighted, the latter unless a point lies outside its subgroup.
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
      let (mut sig, mut pk) = (sig.clone(), pk.clone());
      sig.resolve();
      pk.resolve();
      Message {
        hash,
        sig,
        pk,
        weight: make_batch_verification_weight::<16>(rng),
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
  /// Returns whether the whole batch passed. Takes up to 160 KB of stack.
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

  /// `VerifyBatchInsecure`: every message, but once where a source lists it
  /// again.
  fn verify_batch_insecure(&self, by_hash: &BTreeMap<[u8; 32], Vec<&M>>) -> BlsVerdict {
    let mut taken = BTreeSet::new();
    let mut groups = Vec::new();
    for ids in by_hash.values() {
      let ids = ids.iter().filter(|id| taken.insert(**id));
      groups.push(ids.map(|id| &self.messages[*id]).collect());
    }
    if groups.is_empty() {
      return BlsVerdict::Valid;
    }
    self.verify_weighted(&groups)
  }

  /// `VerifyBatchSecure`: rounds taking the last message of each hash until
  /// none is left, each round checked as one batch.
  fn verify_batch_secure(&self, mut by_hash: BTreeMap<[u8; 32], Vec<&M>>) -> BlsVerdict {
    while !by_hash.is_empty() {
      let mut groups = Vec::new();
      by_hash.retain(|_, ids| {
        groups.extend(ids.pop().map(|id| vec![&self.messages[id]]));
        !ids.is_empty()
      });
      let verdict = self.verify_weighted(&groups);
      if !verdict.is_valid() {
        return verdict;
      }
    }
    BlsVerdict::Valid
  }

  /// Whether the sum of the weighted signatures signs each group's hash with
  /// the sum of the group's weighted keys. No group is empty, and its
  /// messages share a hash that no other group has.
  ///
  /// With `w` the weights, that is `e(g, sum w_i s_i) = prod e(w_i p_i, h_i)`,
  /// one equation in the subgroups however its pairs are combined. So they
  /// are combined by hash or by key, whichever has fewer distinct values, as
  /// Core does from v24.1, and a message alone needs no weight. With a point
  /// outside its subgroup among them the weighted objects are aggregated and
  /// checked in Core's v24.0 order.
  fn verify_weighted(&self, groups: &[Vec<&Message>]) -> BlsVerdict {
    let mut sigs = Vec::new();
    let mut pks = Vec::new();
    let mut weights = Zeroizing::new(Vec::with_capacity(groups.iter().map(Vec::len).sum()));
    let mut by_key: BTreeMap<&[u8; BLS_PK_LEN], Vec<(usize, usize)>> = BTreeMap::new();
    for (at, msg) in groups
      .iter()
      .enumerate()
      .flat_map(|(at, group)| group.iter().map(move |msg| (at, *msg)))
    {
      let (Operand::Group(sig), Operand::Group(pk)) = msg.operands() else {
        return self.verify_in_order(groups);
      };
      by_key.entry(msg.pk.parts().0).or_default().push((at, sigs.len()));
      sigs.push(sig);
      pks.push(pk);
      weights.push(sk_scalar(&msg.weight));
    }
    let hashes: Vec<G2Affine> = groups
      .iter()
      .map(|group| hash_under(self.flag, &group[0].hash).to_affine())
      .collect();
    if let ([sig], [pk], [hash]) = (sigs.as_slice(), pks.as_slice(), hashes.as_slice()) {
      let pair = (Operand::Group(*pk), Operand::Group(*hash));
      return verify_pairs(Operand::Group(*sig), core::iter::once(pair));
    }
    let pairs: Vec<(G1Operand, G2Operand)> = if by_key.len() < groups.len() {
      by_key
        .values()
        .map(|messages| {
          let points: Vec<G2Affine> = messages.iter().map(|(at, _)| hashes[*at]).collect();
          let weights: Zeroizing<Vec<Fr>> = Zeroizing::new(messages.iter().map(|(_, i)| weights[*i]).collect());
          let sum = G2::sum_of_products(&points, &weights).to_affine();
          (Operand::Group(pks[messages[0].1]), Operand::Group(sum))
        })
        .collect()
    } else {
      let mut from = 0;
      groups
        .iter()
        .zip(&hashes)
        .map(|(group, hash)| {
          let messages = from..from + group.len();
          from = messages.end;
          let sum = G1::sum_of_products(&pks[messages.clone()], &weights[messages]).to_affine();
          (Operand::Group(sum), Operand::Group(*hash))
        })
        .collect()
    };
    let sig = G2::sum_of_products(&sigs, &weights).to_affine();
    verify_pairs(Operand::Group(sig), pairs.into_iter())
  }

  /// [`Self::verify_weighted`] with Core's operations in v24.0's order.
  fn verify_in_order(&self, groups: &[Vec<&Message>]) -> BlsVerdict {
    let weighted = |msg: &&Message| {
      (
        mul_signature_insecure(&msg.sig, &msg.weight),
        mul_public_key_insecure(&msg.pk, &msg.weight),
      )
    };
    let mut sigs = Vec::new();
    let mut pks = Vec::new();
    for group in groups {
      let (group_sigs, group_pks): (Vec<BlsSigValue>, Vec<BlsPkValue>) = group.iter().map(weighted).unzip();
      sigs.extend(group_sigs);
      pks.push(aggregate_public_keys_insecure(&group_pks.iter().collect::<Vec<_>>()));
    }
    let hashes: Vec<[u8; 32]> = groups.iter().map(|group| group[0].hash).collect();
    let sig = aggregate_signatures_insecure(&sigs.iter().collect::<Vec<_>>());
    verify_insecure_aggregated(&sig, &pks.iter().collect::<Vec<_>>(), &hashes, self.flag)
  }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::super::tests::TestRng;
  use super::super::{aggregate_signatures_insecure_pair, sub_signatures_insecure};
  use super::*;
  use crate::bls::tests::G1_OFF_SUBGROUP_CHIA;
  use crate::bls::{BlsScChia, BlsScIetf, BlsScheme, BlsSecretKey};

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

  /// Core's insecure batch in v24.0's order: every object weighted, the keys
  /// under each hash added, the aggregate checked.
  fn in_cores_order(groups: &[Vec<&Message>], kind: BlsSchemeKind) -> BlsVerdict {
    let mut sigs = Vec::new();
    let mut pks = Vec::new();
    for group in groups {
      sigs.extend(group.iter().map(|msg| mul_signature_insecure(&msg.sig, &msg.weight)));
      let keys: Vec<BlsPkValue> = group
        .iter()
        .map(|msg| mul_public_key_insecure(&msg.pk, &msg.weight))
        .collect();
      pks.push(aggregate_public_keys_insecure(&keys.iter().collect::<Vec<_>>()));
    }
    let hashes: Vec<[u8; 32]> = groups.iter().map(|group| group[0].hash).collect();
    let sig = aggregate_signatures_insecure(&sigs.iter().collect::<Vec<_>>());
    verify_insecure_aggregated(&sig, &pks.iter().collect::<Vec<_>>(), &hashes, kind)
  }

  /// The equation checked at once against Core's operations in v24.0's
  /// order, on random batches of few keys, few hashes or neither, a few of
  /// them long. A fault spoils one signature or key, or two signatures by
  /// amounts that cancel without weights, or exchanges two, or leaves only
  /// infinities.
  #[rstest]
  #[case::legacy(func_batch_equation::<BlsScChia>, BlsSchemeKind::Legacy)]
  #[case::basic(func_batch_equation::<BlsScIetf>, BlsSchemeKind::Basic)]
  fn combined_pairs_answer_as_cores_order(#[case] assertion: fn(BlsSchemeKind), #[case] kind: BlsSchemeKind) {
    assertion(kind);
  }

  fn func_batch_equation<S: BlsScheme>(kind: BlsSchemeKind) {
    let mut rng = TestRng(9);
    let mut answers = BTreeMap::new();
    for round in 0..120u32 {
      let mut draw = |n: u32| (rng.next_u64() >> 32) as u32 % n;
      let (len, keys, hashes) = (if round % 30 == 0 { 33 } else { 1 + draw(9) }, 1 + draw(4), 1 + draw(6));
      let fault = draw(12);
      let mut messages: Vec<Message> = (0..len)
        .map(|i| {
          let (seed, mut hash) = (draw(keys), [0u8; 32]);
          hash[0] = draw(hashes) as u8;
          let sk = key::<S>(seed);
          let signer = if fault == 0 && i == 0 {
            key::<S>(99)
          } else {
            key::<S>(seed)
          };
          let mut sig = BlsSigValue::from_canonical(&signer.sign_digest(&hash).to_bytes(), kind).unwrap();
          let mut pk = BlsPkValue::from_canonical(&sk.public_key().to_bytes(), kind).unwrap();
          if fault == 1 && i == 0 {
            sig = sub_signatures_insecure(&sig, &sig);
          }
          if fault == 2 && i == 0 {
            pk = aggregate_public_keys_insecure(&[&BlsPkValue::invalid()]);
          }
          if (fault == 3 && i == 0) || fault == 8 {
            sig = sub_signatures_insecure(&sig, &sig);
            pk = aggregate_public_keys_insecure(&[&BlsPkValue::invalid()]);
          }
          if fault == 4 && i == 0 && kind == BlsSchemeKind::Legacy {
            pk = BlsPkValue::from_canonical(&G1_OFF_SUBGROUP_CHIA, kind).unwrap();
          }
          if fault == 5 && i == 0 {
            let off = BlsPkValue::from_canonical(&G1_OFF_SUBGROUP_CHIA, BlsSchemeKind::Legacy).unwrap();
            let off = BlsPkElem::from_impl(&off);
            pk = BlsPkElem::from_impl(&pk).add(&off).add(&off.neg()).into();
          }
          Message {
            hash,
            sig,
            pk,
            weight: make_batch_verification_weight::<16>(&mut TestRng(u64::from(round * 100 + i))),
          }
        })
        .collect();
      let last = messages.len() - 1;
      if fault == 6 && last > 0 {
        let error = BlsSigValue::from_canonical(&key::<S>(98).sign_digest(&[1; 32]).to_bytes(), kind).unwrap();
        messages[0].sig = aggregate_signatures_insecure_pair(&messages[0].sig, &error);
        messages[last].sig = sub_signatures_insecure(&messages[last].sig, &error);
      }
      if fault == 7 {
        let first = messages[0].sig.clone();
        messages[0].sig = core::mem::replace(&mut messages[last].sig, first);
      }
      let mut by_hash: BTreeMap<[u8; 32], Vec<&Message>> = BTreeMap::new();
      for msg in &messages {
        by_hash.entry(msg.hash).or_default().push(msg);
      }
      let groups: Vec<Vec<&Message>> = by_hash.into_values().collect();
      let distinct: BTreeSet<_> = messages.iter().map(|msg| msg.pk.to_bytes(kind)).collect();
      let verifier = BlsBatchVerifier::<u32, u32>::new(false, true, 0, kind);
      let got = verifier.verify_weighted(&groups);
      assert_eq!(got, in_cores_order(&groups, kind), "round {round}");
      let cancels = fault == 6 && last > 0;
      let route = (cancels, distinct.len() < groups.len(), got.is_valid());
      *answers.entry(route).or_insert(0) += 1;
    }
    for by_key in [false, true] {
      for (cancels, valid) in [(false, false), (false, true), (true, false)] {
        assert!(answers.contains_key(&(cancels, by_key, valid)), "{answers:?}");
      }
      assert!(!answers.contains_key(&(true, by_key, true)), "{answers:?}");
    }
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
