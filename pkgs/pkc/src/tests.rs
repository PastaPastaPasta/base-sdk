//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Common test definitions.
//!
//! Benchmarks include this file as well, so items they share take
//! `dash_pkc` paths. Items under `lib_only!` reach crate internals, and
//! benchmarks drop them.

#[cfg(feature = "bls")]
pub mod bls12 {
  use dash_pkc::bls::BlsShareId;
  use dash_types::Numeric;

  use alloc::vec::Vec; // nosemgrep: prelude-no-use-alloc

  /// Build a participant id whose field element is `i`.
  pub fn make_id(i: u32) -> BlsShareId {
    let mut bytes = [0u8; 32];
    bytes[28..32].copy_from_slice(&i.to_be_bytes());
    BlsShareId::from_lendian(bytes)
  }

  /// Build `n` sequential participant ids `1..=n`.
  pub fn sequential_ids(n: usize) -> Vec<BlsShareId> {
    (1..=n).map(|i| make_id(i as u32)).collect()
  }

  /// Build a distinct 32-byte IKM from an index, for multi-signer runs.
  ///
  /// The index is carried in full, so a run of more than 256 signers gets that
  /// many distinct keys instead of wrapping at 256.
  pub fn test_ikm(i: usize) -> [u8; 32] {
    let mut ikm = [0u8; 32];
    ikm[..8].copy_from_slice(&(i as u64).to_be_bytes());
    ikm[24..].copy_from_slice(&(i as u64).wrapping_add(1).to_be_bytes());
    ikm
  }

  /// Build a distinct 32-byte message from an index, for multi-signer runs.
  ///
  /// As with [`test_ikm`], the index is carried in full to keep messages
  /// distinct past 256.
  pub fn test_msg(i: usize) -> [u8; 32] {
    let mut m = [0u8; 32];
    m[..8].copy_from_slice(&(i as u64).to_be_bytes());
    m[8..16].copy_from_slice(&(i as u64).wrapping_mul(7).to_be_bytes());
    m
  }

  lib_only! {
    use crate::bls::{BlsScChia, BlsScheme};
    use crate::bls12::G1Affine;
    use crate::prelude::*;

    use blst::BLST_ERROR;
    use dash_dev::Corpus;
    use hex_conservative::hex;

    use core::fmt;

    /// BLS12-381 scalar field order r, big-endian.
    pub const GROUP_ORDER: [u8; 32] =
      hex!("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001");

    /// Negate a scalar below the group order, as `order - s`.
    ///
    /// Builds the tweak that cancels a key without going through the field
    /// code under test.
    pub fn negate_scalar(s: &[u8; 32]) -> [u8; 32] {
      let mut out = [0u8; 32];
      let mut borrow = 0i16;

      for i in (0..32).rev() {
        let diff = i16::from(GROUP_ORDER[i]) - i16::from(s[i]) - borrow;
        borrow = i16::from(diff < 0);
        out[i] = diff.rem_euclid(256) as u8;
      }
      out
    }

    /// Fixed 32-byte IKMs for deterministic test keys (all 0x00, 0x01, 0x02,
    /// 0x03).
    pub const RSEED: [[u8; 32]; 4] = [[0u8; 32], [1u8; 32], [2u8; 32], [3u8; 32]];

    /// Test message.
    pub const MSG_DEADBEEF: [u8; 32] =
      hex!("deadbeefdeadbeefdeadbeefdeadbeefcafebabecafebabecafebabecafebabe");

    /// A message distinct from [`MSG_DEADBEEF`].
    pub const MSG_8BADFOOD: [u8; 32] =
      hex!("8badf00d8badf00d8badf00d8badf00dfeedfacefeedfacefeedfacefeedface");

    /// Smallest off-subgroup G1 point, Chia-encoded: `x = 4` is the least `x`
    /// with `x^3 + 4` a residue mod `p` and `[r]P != O`.
    pub const G1_OFF_SUBGROUP_CHIA: [u8; 48] =
      hex!("000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000004");

    /// [`G1_OFF_SUBGROUP_CHIA`] in the IETF encoding: compression bit set,
    /// sign bit clear.
    pub const G1_OFF_SUBGROUP_IETF: [u8; 48] =
      hex!("800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000004");

    /// [`G1_OFF_SUBGROUP_CHIA`] with the field prime added to `x`, so the
    /// coordinate is out of range while the flag bits stay untouched.
    pub const G1_X_GE_PRIME_CHIA: [u8; 48] =
      hex!("1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaaf");

    /// The least out-of-range `x`, the field prime itself, Chia-encoded.
    pub const G1_X_EQ_PRIME_CHIA: [u8; 48] =
      hex!("1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab");

    /// The largest `x` the Chia encoding can carry, every bit below the three
    /// flags set, so nothing beyond the flags is left to reinterpret.
    pub const G1_X_MAX_CHIA: [u8; 48] =
      hex!("1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");

    /// Smallest off-subgroup G2 point, Chia-encoded: `x.c0 = 2` is the least
    /// value with `x^3 + 4(1 + u)` square in `Fp2` and `[r]P != O`.
    pub const G2_OFF_SUBGROUP_CHIA: [u8; 96] = hex!(concat!(
      "800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002",
      "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    ));

    /// [`G2_OFF_SUBGROUP_CHIA`] in the IETF encoding: `[x.c1, x.c0]` order,
    /// compression bit and sign bit set.
    pub const G2_OFF_SUBGROUP_IETF: [u8; 96] = hex!(concat!(
      "a00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
      "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002"
    ));

    /// Re-encode a Chia G1 coordinate under the IETF compression bit.
    pub const fn ietf_g1_encoding(mut chia: [u8; 48]) -> [u8; 48] {
      chia[0] |= 0x80;
      chia
    }

    #[derive(Debug)]
    pub enum SerType {
      Signature,
      PublicKey,
    }

    impl fmt::Display for SerType {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
          Self::Signature => "sig",
          Self::PublicKey => "pk",
        })
      }
    }

    /// Pairs each Chia encoding with the same point's IETF encoding.
    ///
    /// The two arms correspond by position, so their lengths must agree
    /// before the zip. A one-sided edit would otherwise drop the tail
    /// silently instead of failing.
    pub fn ser_pairs(kind: SerType) -> Vec<(String, String)> {
      let section = kind.to_string();
      let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "bls12_serialize");
      let legacy: Vec<String> = corpus.scope("chia").vectors(&section);
      let ietf: Vec<String> = corpus.scope("ietf").vectors(&section);
      assert_eq!(legacy.len(), ietf.len(), "bls12_serialize: {section} arms must pair by index");
      legacy.into_iter().zip(ietf).collect()
    }

    /// The reference implementation's outcome for one `bls12_read` input.
    #[derive(Clone, Copy, Debug, Eq, PartialEq, ::serde::Deserialize)]
    #[serde(rename_all = "lowercase")]
    pub enum ReadOutcome {
      Null,
      Valid,
      Invalid,
    }

    /// Whether the `x` of an input the legacy scheme reads as valid has a
    /// point on the curve.
    #[derive(Clone, Copy, Debug, Eq, PartialEq, ::serde::Deserialize)]
    #[serde(rename_all = "lowercase")]
    pub enum Curve {
      On,
      Off,
    }

    /// One `bls12_read` input, its outcome under each scheme and, when the
    /// legacy scheme reads it as valid, whether its `x` has a curve point.
    #[derive(Debug, ::serde::Deserialize)]
    pub struct ReadVector {
      pub class: String,
      #[serde(rename = "in")]
      pub input: String,
      legacy: ReadOutcome,
      basic: ReadOutcome,
      #[serde(default)]
      pub curve: Option<Curve>,
    }

    impl ReadVector {
      pub fn outcome(&self, legacy: bool) -> ReadOutcome {
        if legacy { self.legacy } else { self.basic }
      }
    }

    /// The `bls12_read` vectors of one kind.
    pub fn read_vectors(kind: SerType) -> Vec<ReadVector> {
      Corpus::open(env!("CARGO_MANIFEST_DIR"), "bls12_read").vectors(&kind.to_string())
    }

    /// Whether the legacy G1 encoding `b` holds an `x` with no point on the
    /// curve.
    pub fn chia_pk_off_curve(b: &[u8; 48]) -> bool {
      matches!(
        G1Affine::uncompress(&BlsScChia::pk_ietf_bytes(b)),
        Err(BLST_ERROR::BLST_POINT_NOT_ON_CURVE)
      )
    }

    mod builders {
      use super::*;

      use rstest::rstest;

      #[rstest]
      #[case::ikm(test_ikm)]
      #[case::msg(test_msg)]
      fn injective_past_256(#[case] build: fn(usize) -> [u8; 32]) {
        let mut built: Vec<[u8; 32]> = (0..1000).map(build).collect();
        built.sort_unstable();
        let total = built.len();
        built.dedup();
        assert_eq!(built.len(), total, "index does not survive into the output");
      }
    }
  }
}

#[cfg(feature = "bls24")]
pub mod bls24 {
  lib_only! {
    use crate::bls::BlsShareId;
    use crate::bls24::BLS24_SK_LEN;
    use crate::prelude::*;

    use dash_dev::Corpus;
    use dash_types::Numeric;
    use serde::de::DeserializeOwned;

    /// Key material, one seed per signer.
    pub const SEEDS: [[u8; 32]; 3] = [[1u8; 32], [2u8; 32], [3u8; 32]];

    /// Build a participant id whose scalar is `i`.
    pub fn make_id(i: u32) -> BlsShareId {
      let mut bytes = [0u8; 32];
      bytes[28..32].copy_from_slice(&i.to_be_bytes());
      BlsShareId::from_lendian(bytes)
    }

    /// The scalar `order - s` of a scalar `s` below the order, as big-endian
    /// bytes.
    ///
    /// Builds the tweak that cancels a key without going through the field
    /// code under test.
    pub fn negate_scalar(s: &[u8; BLS24_SK_LEN]) -> [u8; BLS24_SK_LEN] {
      let order = bells::p509::ORDER;
      let mut out = [0u8; BLS24_SK_LEN];
      let mut borrow = 0i16;
      for i in (0..BLS24_SK_LEN).rev() {
        let diff = i16::from(order[i]) - i16::from(s[i]) - borrow;
        borrow = i16::from(diff < 0);
        out[i] = diff.rem_euclid(256) as u8;
      }
      out
    }

    /// The scalar `order + delta` for a `delta` that leaves the high bytes
    /// unchanged, as big-endian bytes.
    pub fn order_plus(delta: i8) -> [u8; BLS24_SK_LEN] {
      let mut bytes = bells::p509::ORDER;
      bytes[BLS24_SK_LEN - 1] = bytes[BLS24_SK_LEN - 1].wrapping_add_signed(delta);
      bytes
    }

    /// The scalar of a small number, as big-endian bytes.
    pub fn small_scalar(v: u8) -> [u8; BLS24_SK_LEN] {
      let mut bytes = [0u8; BLS24_SK_LEN];
      bytes[BLS24_SK_LEN - 1] = v;
      bytes
    }

    /// The rows of the section `name` of the corpus `bls24_<name>`, keyed
    /// twice, each with both of its keys.
    pub fn nested_rows<T: DeserializeOwned>(name: &str) -> Vec<(String, String, T)> {
      Corpus::open(env!("CARGO_MANIFEST_DIR"), &format!("bls24_{name}")).nested_rows(name)
    }
  }
}

#[cfg(feature = "ecdsa")]
pub mod ecdsa {
  use hex_conservative::hex;

  /// Fixed secret key scalar the signing benchmarks run against.
  pub const ALICE_SK: [u8; 32] = hex!("0123456789abcdef0123456789abcdeffedcba9876543210fedcba9876543210");

  /// Derive a distinct 32-byte message digest from an index.
  pub fn message_hash(i: u16) -> [u8; 32] {
    let mut h = [0u8; 32];
    h[0] = i as u8;
    h[31] = (i >> 8) as u8;
    h
  }

  lib_only! {
    use crate::ecdsa::curve_consts::ORDER;
    use crate::ecdsa::{Compression, EcdsaPublicKey, EcdsaRecSignature, EcdsaSecretKey, EcdsaSignature};

    use rstest::fixture;

    pub const BOB_SK: [u8; 32] = hex!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    pub const MSG: [u8; 32] = hex!("deadbeefdeadbeefdeadbeefdeadbeefcafebabecafebabecafebabecafebabe");

    /// DER object identifier of `id-ecPublicKey`.
    const OID_EC_PUBLIC_KEY: [u8; 7] = hex!("2a8648ce3d0201");

    /// DER object identifier of the named curve secp256k1.
    const OID_SECP256K1: [u8; 5] = hex!("2b8104000a");

    /// Negate a scalar modulo the curve order (`order - s`).
    ///
    /// Turns a low-S signature into a high-S one, which the library never
    /// makes, and builds the tweak that cancels a key.
    pub fn negate_scalar(s: &[u8]) -> [u8; 32] {
      let mut out = [0u8; 32];
      let mut borrow = 0i16;
      for i in (0..32).rev() {
        let diff = i16::from(ORDER[i]) - i16::from(s[i]) - borrow;
        borrow = i16::from(diff < 0);
        out[i] = diff.rem_euclid(256) as u8;
      }
      out
    }

    #[fixture]
    pub fn alice_pk() -> EcdsaPublicKey {
      alice_sk().public_key()
    }

    #[fixture]
    pub fn alice_sk() -> EcdsaSecretKey {
      EcdsaSecretKey::from_bytes(&ALICE_SK, Compression::Compressed).unwrap()
    }

    #[fixture]
    pub fn bob_sk() -> EcdsaSecretKey {
      EcdsaSecretKey::from_bytes(&BOB_SK, Compression::Compressed).unwrap()
    }

    #[fixture]
    pub fn alice_rec_sig() -> EcdsaRecSignature {
      alice_sk().sign_recoverable(&MSG)
    }

    #[fixture]
    pub fn alice_sig() -> EcdsaSignature {
      alice_sk().sign_digest(&MSG)
    }

    /// Unwrap a DER SubjectPublicKeyInfo to its SEC1 point, or `None` unless
    /// it is strict DER naming secp256k1.
    pub fn spki_to_sec1(der: &[u8]) -> Option<&[u8]> {
      let (spki, rest) = der_read(der, 0x30)?;
      let (algorithm, key) = der_read(spki, 0x30)?;
      let (bits, tail) = der_read(key, 0x03)?;
      let (oid, params) = der_read(algorithm, 0x06)?;
      let (curve, params_tail) = der_read(params, 0x06)?;
      let named = oid == OID_EC_PUBLIC_KEY && curve == OID_SECP256K1;
      if !named || !rest.is_empty() || !tail.is_empty() || !params_tail.is_empty() {
        return None;
      }
      // A point is whole bytes, so its bit string has no unused bits.
      bits.strip_prefix(&[0u8])
    }

    /// Read one DER element tagged `tag`, returning its contents and the
    /// rest. Lengths must take their shortest form.
    fn der_read(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
      let (&[found, first], input) = input.split_first_chunk::<2>()?;
      let (len, input) = match first {
        0x00..=0x7f => (usize::from(first), input),
        0x81 => {
          let (&[len], input) = input.split_first_chunk::<1>()?;
          (len >= 0x80).then_some((usize::from(len), input))?
        }
        0x82 => {
          let (&len, input) = input.split_first_chunk::<2>()?;
          let len = usize::from(u16::from_be_bytes(len));
          (len >= 0x100).then_some((len, input))?
        }
        _ => return None,
      };
      (found == tag && input.len() >= len).then(|| input.split_at(len))
    }
  }
}

#[cfg(feature = "eddsa")]
pub mod eddsa {
  use hex_conservative::hex;

  /// The message the signing benchmarks cover.
  pub const MSG: &[u8] = b"dash platform node";

  /// The platform account secret at DIP-9 `m/9'/5'/3'/4'` for the
  /// "abandon ... about" mnemonic.
  pub const ALICE_SK: [u8; 32] = hex!("80035d9c2f89971a9c9fad826bba8be9328f1686ae555e912949c2c32800c379");

  /// The public key [`ALICE_SK`] derives to.
  pub const ALICE_PK: [u8; 32] = hex!("c352476b459846a552263aef12d35ce05d03ae9c6cfa380747d3700cdbb5c75f");

  lib_only! {
    use crate::eddsa::{EddsaPublicKey, EddsaSecretKey, EddsaSignature};

    use rstest::fixture;

    pub const ALICE_PK_HASH: &str = "834b7cd3bba35f514f36704b5a553423c39a8df8";

    /// An unrelated secret, for tests that need two distinct keys.
    pub const BOB_SK: [u8; 32] = hex!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");

    /// A y-coordinate the curve equation has no solution for, so the point
    /// cannot be decompressed.
    pub const OFF_CURVE_PK: [u8; 32] = hex!("0200000000000000000000000000000000000000000000000000000000000000");

    /// The low-order points in canonical encoding, the identity among them.
    /// A signature under any of these verifies for almost every message.
    pub const SMALL_ORDER_PKS: [[u8; 32]; 7] = [
      hex!("0000000000000000000000000000000000000000000000000000000000000000"),
      hex!("0100000000000000000000000000000000000000000000000000000000000000"),
      hex!("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
      hex!("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"),
      hex!("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
      hex!("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
      hex!("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    ];

    #[fixture]
    pub fn alice_sk() -> EddsaSecretKey {
      EddsaSecretKey::from_bytes(&ALICE_SK)
    }

    #[fixture]
    pub fn alice_pk() -> EddsaPublicKey {
      EddsaPublicKey::from_bytes(&ALICE_PK).unwrap()
    }

    #[fixture]
    pub fn bob_sk() -> EddsaSecretKey {
      EddsaSecretKey::from_bytes(&BOB_SK)
    }

    #[fixture]
    pub fn alice_sig() -> EddsaSignature {
      alice_sk().sign_message(MSG)
    }
  }
}

#[cfg(feature = "hke")]
pub mod hke {
  /// A master secret the benchmarks run against.
  pub const ALICE_DK: [u8; 32] = [0x11; 32];

  lib_only! {
    use crate::hke::{HkeDecapKey, HkeEncapKey};
    use crate::prelude::*;

    use dash_dev::{vec_from_hex, Corpus};
    use rstest::fixture;
    use serde::de::DeserializeOwned;
    use serde::Deserialize;

    /// An unrelated master secret, for tests that need two distinct keys.
    pub const BOB_DK: [u8; 32] = [0x22; 32];

    /// Reads one section of the ELIP-0222 vectors.
    pub fn vectors<G: DeserializeOwned>(section: &str) -> Vec<Vector<G, Expected>> {
      Corpus::open(env!("CARGO_MANIFEST_DIR"), "hke_elip0222").vectors(section)
    }

    /// `a || b` as bytes, the layout of an encapsulation key or a capsule.
    pub fn concat(a: &str, b: &str) -> Vec<u8> {
      [vec_from_hex(a), vec_from_hex(b)].concat()
    }

    #[fixture]
    pub fn alice_dk() -> HkeDecapKey {
      HkeDecapKey::from_bytes(&ALICE_DK).unwrap()
    }

    #[fixture]
    pub fn alice_ek() -> HkeEncapKey {
      alice_dk().encap_key()
    }

    #[fixture]
    pub fn bob_dk() -> HkeDecapKey {
      HkeDecapKey::from_bytes(&BOB_DK).unwrap()
    }

    /// An ELIP-0222 vector, its inputs and the values to compute unless it
    /// must fail.
    #[derive(Deserialize)]
    pub struct Vector<G, E> {
      pub comment: String,
      pub given: G,
      pub expected: Option<E>,
    }

    /// Inputs of key expansion and encapsulation.
    #[derive(Deserialize)]
    pub struct KeyGiven {
      pub msk: String,
      pub e: String,
      pub m: String,
    }

    /// Inputs of encapsulation to a given key.
    #[derive(Deserialize)]
    pub struct EncapsGiven {
      #[serde(rename = "B")]
      pub b: String,
      pub ek: String,
      pub e: String,
      pub m: String,
    }

    /// Inputs of decapsulation.
    #[derive(Deserialize)]
    pub struct DecapsGiven {
      pub msk: String,
      #[serde(rename = "E_bytes")]
      pub e_bytes: String,
      pub c: String,
    }

    /// The public key, capsule and shared secret a vector expects.
    #[derive(Deserialize)]
    pub struct Expected {
      #[serde(rename = "B")]
      pub b: Option<String>,
      pub ek: Option<String>,
      #[serde(rename = "E_bytes")]
      pub e_bytes: Option<String>,
      pub c: Option<String>,
      #[serde(rename = "K")]
      pub k: String,
    }
  }
}

#[cfg(feature = "mldsa")]
pub mod mldsa {
  use hex_conservative::hex;

  /// The message the signing tests and benchmarks cover.
  pub const MSG: &[u8] = b"dash-pkc test message";

  /// A seed of one counting run.
  pub const ALICE_SK: [u8; 32] = hex!("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");

  lib_only! {
    use crate::mldsa::{MlDsaCtxStr, MlDsaPublicKey, MlDsaSecretKey, MlDsaSignature};

    use rstest::fixture;

    /// An unrelated seed, for tests that need two distinct keys.
    pub const BOB_SK: [u8; 32] = hex!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");

    /// A context string, for tests that sign under one.
    pub const CTX: &[u8] = b"dash-pkc test context";

    #[fixture]
    pub fn alice_sk() -> MlDsaSecretKey {
      MlDsaSecretKey::from_bytes(&ALICE_SK)
    }

    #[fixture]
    pub fn alice_pk() -> MlDsaPublicKey {
      alice_sk().public_key()
    }

    #[fixture]
    pub fn bob_sk() -> MlDsaSecretKey {
      MlDsaSecretKey::from_bytes(&BOB_SK)
    }

    #[fixture]
    pub fn alice_sig() -> MlDsaSignature {
      alice_sk().sign_message(MSG, MlDsaCtxStr::default()).unwrap()
    }
  }
}

#[cfg(feature = "mlkem")]
pub mod mlkem {
  use hex_conservative::hex;

  /// A seed whose halves `d` and `z` are distinct counting runs.
  pub const ALICE_DK: [u8; 64] = hex!(
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
     202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
  );

  lib_only! {
    use crate::mlkem::{MlKemDecapKey, MlKemEncapKey};
    use crate::prelude::*;

    use dash_dev::Corpus;
    use rstest::fixture;
    use serde::de::DeserializeOwned;
    use serde::Deserialize;

    /// An unrelated seed, for tests that need two distinct keys.
    pub const BOB_DK: [u8; 64] = hex!(
      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
       bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    );

    #[derive(Deserialize)]
    struct Group<T> {
      tests: Vec<T>,
    }

    /// Reads the cases of every group in a Wycheproof corpus.
    pub fn wycheproof_cases<T: DeserializeOwned>(name: &str) -> Vec<T> {
      let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), name);
      corpus.vectors::<Group<T>>("testGroups").into_iter().flat_map(|g| g.tests).collect()
    }

    #[fixture]
    pub fn alice_dk() -> MlKemDecapKey {
      MlKemDecapKey::from_bytes(&ALICE_DK)
    }

    #[fixture]
    pub fn alice_ek() -> MlKemEncapKey {
      alice_dk().encap_key()
    }

    #[fixture]
    pub fn bob_dk() -> MlKemDecapKey {
      MlKemDecapKey::from_bytes(&BOB_DK)
    }
  }
}

#[cfg(feature = "slhdsa")]
pub mod slhdsa {
  use hex_conservative::hex;

  /// The message the signing tests and benchmarks cover.
  pub const MSG: &[u8] = b"dash-pkc test message";

  /// Seeds of one counting run, `SK.seed || SK.prf || PK.seed`.
  pub const ALICE_SK: [u8; 72] = hex!(
    "000102030405060708090a0b0c0d0e0f1011121314151617\
     18191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f\
     303132333435363738393a3b3c3d3e3f4041424344454647"
  );

  lib_only! {
    use crate::prelude::*;
    use crate::slhdsa::{SlhDsaCtxStr, SlhDsaPublicKey, SlhDsaSecretKey, SlhDsaSignature};

    use dash_dev::Corpus;
    use rstest::fixture;
    use serde::de::DeserializeOwned;
    use serde::Deserialize;

    /// An unrelated seed, for tests that need two distinct keys.
    pub const BOB_SK: [u8; 72] = [0xaa; 72];

    /// A context string, for tests that sign under one.
    pub const CTX: &[u8] = b"dash-pkc test context";

    #[derive(Deserialize)]
    struct Group<T> {
      tests: Vec<T>,
    }

    /// Reads the cases of every group in an ACVP corpus.
    pub fn acvp_cases<T: DeserializeOwned>(name: &str) -> Vec<T> {
      let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), name);
      corpus.vectors::<Group<T>>("testGroups").into_iter().flat_map(|g| g.tests).collect()
    }

    #[fixture]
    pub fn alice_sk() -> SlhDsaSecretKey {
      SlhDsaSecretKey::from_bytes(&ALICE_SK)
    }

    #[fixture]
    pub fn alice_pk() -> SlhDsaPublicKey {
      alice_sk().public_key()
    }

    #[fixture]
    pub fn bob_sk() -> SlhDsaSecretKey {
      SlhDsaSecretKey::from_bytes(&BOB_SK)
    }

    #[fixture]
    pub fn alice_sig() -> SlhDsaSignature {
      alice_sk().sign_message(MSG, SlhDsaCtxStr::default())
    }
  }
}
