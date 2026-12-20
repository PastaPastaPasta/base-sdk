//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! BLS24-509.

use crate::field::{self, SignedField};
use crate::params::{Bls24Params, Twist};
use crate::util::Repr;

use crypto_bigint::{U448, U512};

/// The base field, of a prime of 509 bits.
pub type Fp = field::Fp<Params, { U512::LIMBS }>;

/// The scalar field, of an order of 409 bits.
pub type Fr = field::Fr<Params, { U448::LIMBS }, FR_SIZE>;

/// Bytes of an element of the base field.
pub const FP_SIZE: usize = Fp::BYTES;

/// Bytes of a scalar, and of a secret key.
pub const FR_SIZE: usize = 52;

/// Bytes of a compressed point of G1, and of a signature.
pub const G1_SIZE: usize = FP_SIZE;

/// Bytes of a compressed point of G2, and of a public key.
pub const G2_SIZE: usize = 4 * FP_SIZE;

/// `p`, big-endian.
pub const MODULUS: [u8; FP_SIZE] = field::be_bytes(&Fp::MODULUS);

/// `r`, big-endian.
pub const ORDER: [u8; FR_SIZE] = field::be_bytes(&Fr::ORDER);

/// The definition of BLS24-509.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Params;

impl crate::sealed::Sealed for Params {}

impl Bls24Params for Params {
  type Fp = Fp;
  type Fr = Fr;
  type G1Repr = Repr<G1_SIZE>;
  type G2Repr = Repr<G2_SIZE>;

  /// `x0 = -2^51 - 2^28 + 2^11 - 1`
  ///
  /// # References
  ///
  /// - Table 4, "Attractive Subfamilies of BLS Curves for Implementing High-Security Pairings", IACR ePrint 2011/465 <https://eprint.iacr.org/2011/465>
  ///
  ///   > -1 + 2^11 - 2^28 - 2^51 | 4 | 509 | 409 | 205
  const SEED: i64 = -0x800000ffff801;

  /// The least generator.
  const SCALAR_GENERATOR: u32 = 11;

  /// `b` and the twist of the seeds `7 mod 72`.
  ///
  /// # References
  ///
  /// - Table 1, "Attractive Subfamilies of BLS Curves for Implementing High-Security Pairings", IACR ePrint 2011/465 <https://eprint.iacr.org/2011/465>
  const B: i64 = 1;
  const TWIST: Twist = Twist::D;

  /// The cofactor times the point of abscissa 3 with the larger ordinate.
  ///
  /// # References
  ///
  /// - `g1_generator` of `BLS24_509_PARAMS` of kamel78/efficient-rust-pairings <https://github.com/kamel78/efficient-rust-pairings/blob/bc646242/pairings/src/parameters/paramlist.rs#L1121-L1122>
  const G1_GENERATOR: [Fp; 2] = [
    Fp::from_be_hex("118f08cec4c82dcaa9c240b50ec60aaff53da181abb24f4f1bb96c09c696da1ffb1794746cf9a0582e5ed2ecb5689c3d57a6140ee29d099619c455279c82e2d3"),
    Fp::from_be_hex("086b48a4539e514dbd0754cfe03ddd7a76f9b894af4f84f523d34d14880e62b69e0bf48700be85cf53e15ba009df292e06f4512eb44eb6d3c8be9388e23bed96"),
  ];

  /// The cofactor times the point of abscissa 2 with the larger ordinate.
  ///
  /// # References
  ///
  /// - `g2_generator` of `BLS24_509_PARAMS` of kamel78/efficient-rust-pairings <https://github.com/kamel78/efficient-rust-pairings/blob/bc646242/pairings/src/parameters/paramlist.rs#L1123-L1130>
  const G2_GENERATOR: [[Fp; 4]; 2] = [[
    Fp::from_be_hex("123cc561d1499dae80798048d9f46fdbfcbcd51c4508d60a0c46179bcbff78f80d597747c6b5b97953e9d62586992e2c2a1fc5462c47ae295c72638e85273f8f"),
    Fp::from_be_hex("0f97c7e528532cf37f3b8a21fdc07f53f2260d16bb6fa7aecfbce145377167600553784fe96252efecbb3720d2f07bc6f33dfd5aa25dbffd4510405463ffc9f3"),
    Fp::from_be_hex("03de8a4c14160d408a6bea37ba5d3444acd95078eca5a76ca38efaf845f4138540b701bb015b5a69ce63d0c815b94d4a566e0860e776b2910be8fc05926fd0f6"),
    Fp::from_be_hex("086c71f1c9a51ae6aeec302981522c554f80479568fbd94cc88f13507a9dfb996eedbb728f17104aa0b8bdc129ef769a644f991180ed0ea144b6b335ea6c48a5"),
  ], [
    Fp::from_be_hex("0c7953c751a321fcee30fcfd7897b5e6fe2df1eed13ecbd99584f6f4a915eed9d0de0c254568d8ffaba5431cd61879148038c4b420ff7dec044b3322655c91eb"),
    Fp::from_be_hex("0ee4df146811c6677452772ff571ba3a4084ef493a598035ed97041e0d0b794dd61bbe5fbf6de8b4acd3784108e7d4d297183a0f5b3819c78a58de40bcc3741d"),
    Fp::from_be_hex("06ed0ec4a37bb33e3f404cca5bc93ba0b9ae66357692a40b396ad84023f6d0244a000978e5f4f4c8b5cf43961466ba245b4ed05c6f61a6720780929174abf85a"),
    Fp::from_be_hex("05f972beae3500743c88ded72b744ef5df15e4c28a008f896251220977348789bcb8cd7a867094dff1cf084a41197d3e144237174c32b167a48c2e0b453cc933"),
  ]];

  type ExpandHash = sha2::Sha384;

  /// The 192-bit level, which an estimate of 193 bits meets.
  ///
  /// # References
  ///
  /// - Table 5, "A short-list of pairing-friendly curves resistant to the Special TNFS algorithm at the 192-bit security level", IACR ePrint 2024/1223 <https://eprint.iacr.org/2024/1223>
  ///
  ///   > BLS24 | -2^51 - 2^28 + 2^11 - 1 | (0, 1) | 19 | 509 | 409 | 1.25 |
  ///   > 12202 | 193
  const SECURITY_BITS: usize = 192;
  const SIG_DST: &'static [u8] = b"BLS_SIG_BLS24509G1_XMD:SHA-384_SVDW_RO_POP_";
  const POP_DST: &'static [u8] = b"BLS_POP_BLS24509G1_XMD:SHA-384_SVDW_RO_POP_";

  type KeyHash = sha2::Sha512;

  /// The secret operations take at most 25 KiB of stack, or 50 KiB in debug.
  fn wipe_stack() {
    zeroize::zeroize_stack::<{ 64 * 1024 }>();
  }
}

crate::macros::impl_curve_ops!(Params);

/// A point of G1 of BLS24-509.
pub type B24509G1 = crate::group::G1<Params>;
/// A point of G2 of BLS24-509.
pub type B24509G2 = crate::group::G2<Params>;
/// A scalar of BLS24-509.
pub type B24509Scalar = Fr;
/// A BLS24-509 secret key.
pub type B24509SecretKey = crate::scheme::SecretKey<Params>;
/// A BLS24-509 public key, a point of G2.
pub type B24509PublicKey = crate::scheme::PublicKey<Params>;
/// A BLS24-509 signature, a point of G1.
pub type B24509Signature = crate::scheme::Signature<Params>;
/// The bytes of a BLS24-509 public key.
pub type B24509PkBytes = <Params as Bls24Params>::G2Repr;
/// The bytes of a BLS24-509 signature.
pub type B24509SigBytes = <Params as Bls24Params>::G1Repr;

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::error::Error;
  use crate::group::{G1, G2};
  use crate::h2c::hash_to_g1;
  use crate::params::ScalarField;
  use crate::prelude::*;
  use crate::scheme::{PublicKey, SecretKey, Signature};
  use crate::tests::{assert_decodes, assert_multiples, assert_pairings, assert_traces, given, nested_rows, rows};

  use dash_dev::{arr_from_hex, vec_from_hex, Corpus};
  use digest::Digest;
  use group::Group;
  use rstest::rstest;
  use serde::Deserialize;

  /// The public key of a valid encoding in hex.
  fn read_pk(hex: &str) -> PublicKey<Params> {
    PublicKey::from_bytes(&Repr::from(arr_from_hex(hex))).unwrap()
  }

  /// The signature of a valid encoding in hex.
  fn read_sig(hex: &str) -> Signature<Params> {
    Signature::from_bytes(&Repr::from(arr_from_hex(hex))).unwrap()
  }

  #[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
  struct HashVector {
    dst: String,
    out: String,
  }

  /// hash_to_curve under both ciphersuites against a generator program.
  #[rstest]
  fn hashes(#[values("bls24_509_relic", "bls24_509_sage")] name: &str) {
    for (msg, tag, v) in nested_rows::<HashVector>(name, "hash") {
      let point = hash_to_g1::<Params>(&vec_from_hex(&msg), v.dst.as_bytes());
      let bytes: [u8; G1_SIZE] = Signature(point).to_bytes().into();
      assert_eq!(bytes, arr_from_hex(&v.out), "{msg}, {tag}");
    }
  }

  #[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
  struct MultipleVector {
    k: Option<String>,
    out: String,
  }

  /// Multiples of the generators against a generator program.
  #[rstest]
  fn multiples(#[values("bls24_509_relic", "bls24_509_sage")] name: &str) {
    for (case, v) in rows::<MultipleVector>(name, "mul_g1") {
      let k = Fr::from_be_bytes_reduced(&vec_from_hex(given(v.k.as_deref(), &case)));
      let point = G1::<Params>::generator() * k;
      assert_eq!(Signature(point).to_bytes(), Repr(arr_from_hex(&v.out)), "{case}");
    }
    for (case, v) in rows::<MultipleVector>(name, "mul_g2") {
      let k = Fr::from_be_bytes_reduced(&vec_from_hex(given(v.k.as_deref(), &case)));
      let point = G2::<Params>::generator() * k;
      assert_eq!(PublicKey(point).to_bytes(), Repr(arr_from_hex(&v.out)), "{case}");
    }
  }

  /// Multiples of the generators of kamel78 and its pairing.
  #[rstest]
  fn kamel() {
    assert_multiples::<Params>("bls24_509_kamel");
    assert_traces::<Params>("bls24_509_kamel");
  }

  /// A generator program's verdicts on compressed points, near the curve's
  /// points of small order, and off the curve.
  #[rstest]
  fn decode(#[values("bls24_509_relic", "bls24_509_sage")] name: &str) {
    assert_decodes::<Params>(name);
  }

  #[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
  struct KeyGenVector {
    sk: String,
  }

  /// KeyGen against `contrib/gen_keygen.py`, by the input key material, the
  /// salt and the key_info. The default salt is also left to KeyGen.
  #[rstest]
  fn keygen() {
    let default = <<Params as Bls24Params>::KeyHash as Digest>::digest(b"BLS-SIG-KEYGEN-SALT-");
    let salts = rows::<BTreeMap<String, BTreeMap<String, KeyGenVector>>>("bls24_509_keygen", "keygen");
    for (ikm, by_salt) in salts {
      let mut salts = by_salt.keys().map(|salt| vec_from_hex(salt));
      assert!(salts.any(|salt| salt == default.as_slice()), "{ikm}: no default salt");
      for (salt, by_info) in by_salt {
        assert!(!by_info.is_empty(), "{ikm}, {salt}");
        for (info, v) in by_info {
          let (ikm, salt, info) = (vec_from_hex(&ikm), vec_from_hex(&salt), vec_from_hex(&info));
          let sk = SecretKey::<Params>::key_gen(&ikm, Some(&salt), &info).unwrap();
          assert_eq!(sk.to_bytes().as_ref(), vec_from_hex(&v.sk), "{v:?}");
          assert_eq!(SecretKey::<Params>::from_bytes(&vec_from_hex(&v.sk)), Ok(sk.clone()));
          if salt == default.as_slice() {
            assert_eq!(SecretKey::<Params>::key_gen(&ikm, None, &info), Ok(sk));
          }
        }
      }
    }
  }

  #[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
  struct SignVector {
    sk: Option<String>,
    pk: String,
    sig: String,
    pop: String,
  }

  /// SkToPk, Sign and PopProve against RELIC, and their verification.
  #[rstest]
  fn relic_sign() {
    for (key, msg, v) in nested_rows::<SignVector>("bls24_509_relic", "sign") {
      let sk = SecretKey::<Params>::from_bytes(&vec_from_hex(given(v.sk.as_deref(), &key))).unwrap();
      let pk = read_pk(&v.pk);
      let sig = read_sig(&v.sig);
      let pop = read_sig(&v.pop);
      assert_eq!(sk.public_key(), pk, "{key}, {msg}");
      assert_eq!(sk.sign(&vec_from_hex(&msg)), sig, "{key}, {msg}");
      assert_eq!(sk.prove_possession(), pop, "{key}, {msg}");
      assert_eq!(pk.verify(&vec_from_hex(&msg), &sig), Ok(()));
      assert_eq!(pk.verify_possession(&pop), Ok(()));
    }
  }

  #[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
  struct AggregateVector {
    pks: Vec<String>,
    msgs: Vec<String>,
    sig: String,
    out: Verified,
  }

  /// RELIC's verdict on an aggregate signature.
  #[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq)]
  #[serde(rename_all = "snake_case")]
  enum Verified {
    Valid,
    Invalid,
  }

  /// AggregateVerify, and FastAggregateVerify where one message is signed,
  /// against RELIC's pairing products.
  #[rstest]
  fn relic_aggregates() {
    let vectors: Vec<AggregateVector> =
      Corpus::open(env!("CARGO_MANIFEST_DIR"), "bls24_509_relic").vectors("aggregate");
    for (case, v) in vectors.into_iter().enumerate() {
      let pks: Vec<PublicKey<Params>> = v.pks.iter().map(|pk| read_pk(pk)).collect();
      let pks: Vec<&PublicKey<Params>> = pks.iter().collect();
      let msgs: Vec<Vec<u8>> = v.msgs.iter().map(|msg| vec_from_hex(msg)).collect();
      let msgs: Vec<&[u8]> = msgs.iter().map(Vec::as_slice).collect();
      let sig = read_sig(&v.sig);
      let expected = match v.out {
        Verified::Valid => Ok(()),
        Verified::Invalid => Err(Error::VerifyFailed),
      };
      assert_eq!(sig.aggregate_verify(&msgs, &pks), expected, "{case}");
      if msgs.iter().all(|msg| *msg == msgs[0]) {
        assert_eq!(sig.fast_aggregate_verify(msgs[0], &pks), expected, "{case}");
      }
    }
  }

  #[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
  struct ThresholdVector {
    msg: String,
    ids: Vec<String>,
    master_pks: Vec<String>,
    pk_shares: Vec<String>,
    sig_shares: Vec<String>,
    sig: String,
  }

  /// Shares of public keys and recovery of signatures against RELIC.
  #[rstest]
  fn relic_threshold() {
    for (threshold, count, v) in nested_rows::<ThresholdVector>("bls24_509_relic", "threshold") {
      let case = alloc::format!("{threshold} of {count}");
      let count: usize = count.parse().unwrap();
      assert_eq!(v.master_pks.len(), threshold.parse::<usize>().unwrap(), "{case}");
      let shares = [&v.ids, &v.pk_shares, &v.sig_shares];
      assert_eq!(shares.map(Vec::len), [count; 3], "{case}");
      let master: Vec<PublicKey<Params>> = v.master_pks.iter().map(|pk| read_pk(pk)).collect();
      let master: Vec<&PublicKey<Params>> = master.iter().collect();
      let msg = vec_from_hex(&v.msg);
      let mut shares = Vec::new();
      for ((id, pk), sig) in v.ids.iter().zip(&v.pk_shares).zip(&v.sig_shares) {
        let id = Fr::from_be_bytes_reduced(&vec_from_hex(id));
        let pk = read_pk(pk);
        let sig = read_sig(sig);
        assert_eq!(PublicKey::derive_share(&master, &id), Ok(pk), "{case}");
        assert_eq!(pk.verify(&msg, &sig), Ok(()));
        shares.push((id, sig));
      }
      assert_eq!(Signature::recover(&shares), Ok(read_sig(&v.sig)), "{case}");
    }
  }

  /// The pairing of multiples of the generators against a generator program.
  #[rstest]
  fn pairings(#[values("bls24_509_relic", "bls24_509_sage")] name: &str) {
    assert_pairings::<Params>(name);
  }

  #[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
  struct Sizes {
    p: String,
    r: String,
    fp_bytes: usize,
    fr_bytes: usize,
  }

  /// The exported moduli and sizes against the derivation.
  #[rstest]
  fn exported_constants() {
    let d: Sizes = Corpus::open(env!("CARGO_MANIFEST_DIR"), "bls24_509_curve").root();
    assert_eq!(
      (MODULUS.as_slice(), ORDER.as_slice()),
      (vec_from_hex(&d.p).as_slice(), vec_from_hex(&d.r).as_slice())
    );
    assert_eq!((FP_SIZE, FR_SIZE), (d.fp_bytes, d.fr_bytes));
    assert_eq!((G1_SIZE, G2_SIZE), (d.fp_bytes, 4 * d.fp_bytes));
  }
}
