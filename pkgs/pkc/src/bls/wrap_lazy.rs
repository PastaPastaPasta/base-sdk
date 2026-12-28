//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Lazily decoded BLS fields, Core's `CBLSLazyWrapper`.

use super::group::{G1, G2};
use super::scheme_ctx::{BlsSchemeKind, BlsSchemeSource};
use super::wrap_codec::{is_zero, BlsWirePoint};
use super::wrap_value::BlsValue;
use super::{BLS_PK_LEN, BLS_SIG_LEN};

use bitcoin_hashes::sha256d::Hash as Sha256d;
use dash_num::Hash256;
#[cfg(feature = "codec")]
use dash_types::type_id::Unencodable;
use dash_types::Numeric;
use hex_conservative::DisplayHex;
use spin::Mutex;

use core::fmt::{self, Debug, Formatter};

/// A BLS field kept as raw bytes until first use, with the scheme captured
/// when it was decoded.
///
/// Decoding never fails. The object changes state as Core's does, through
/// shared references. A failed [`Self::get`] makes it serialize and hash as
/// zeros. Serializing under another scheme before a successful
/// [`Self::get`] overwrites the raw bytes with zeros.
///
/// Each object behaves as a freshly unserialized Core wrapper. Core's
/// `Unserialize` into a used wrapper can keep a stale object, which this type
/// cannot express, so decode every field into a new object.
#[cfg_attr(feature = "codec", derive(Unencodable))]
pub struct BlsLazy<K: BlsWirePoint<N>, const N: usize> {
  state: Mutex<LazyState<K, N>>,
}

/// A lazily decoded public key.
pub type BlsLazyPk = BlsLazy<G1, BLS_PK_LEN>;
/// A lazily decoded signature.
pub type BlsLazySig = BlsLazy<G2, BLS_SIG_LEN>;

/// Core's lazy wrapper fields, under one lock as Core keeps them.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "codec", derive(Unencodable))]
struct LazyState<K: BlsWirePoint<N>, const N: usize> {
  /// Core's `vecBytes`, the raw or re-serialized bytes.
  buf: [u8; N],
  /// Core's `bufValid`, whether `buf` is current.
  buf_valid: bool,
  /// Core's `bufLegacyScheme`, the scheme of `buf`.
  scheme: BlsSchemeKind,
  /// Core's `obj`, present when `objInitialized`.
  obj: Option<BlsValue<K, N>>,
}

impl<K: BlsWirePoint<N>, const N: usize> LazyState<K, N> {
  /// Neither bytes nor an object; Core's default object.
  fn is_default(&self) -> bool {
    !self.buf_valid && self.obj.is_none()
  }

  /// `Serialize(s, scheme)`.
  fn serialize(&mut self, scheme: BlsSchemeKind) -> [u8; N] {
    if self.is_default() {
      self.buf = [0u8; N];
    } else if !self.buf_valid || self.scheme != scheme {
      // Without an object this writes zeros, Core's default object.
      self.buf = self.obj.as_ref().map_or([0u8; N], |obj| obj.to_bytes(scheme));
      self.buf_valid = true;
      self.scheme = scheme;
    }
    self.buf
  }

  /// `Get()` up to decoding. Returns the result when it needs no decoding,
  /// otherwise the bytes and scheme to decode.
  fn cached(&self) -> Result<BlsValue<K, N>, ([u8; N], BlsSchemeKind)> {
    match &self.obj {
      Some(obj) => Ok(obj.clone()),
      None if !self.buf_valid => Ok(BlsValue::invalid()),
      None => Err((self.buf, self.scheme)),
    }
  }

  /// Finishes `Get()` with `decoded`, the decode of `buf` under `scheme`.
  ///
  /// Returns `None` and changes nothing when the state no longer decodes
  /// `buf` under `scheme`; the caller then starts over.
  fn publish(
    &mut self,
    buf: &[u8; N],
    scheme: BlsSchemeKind,
    decoded: Option<BlsValue<K, N>>,
  ) -> Option<BlsValue<K, N>> {
    match self.cached() {
      Ok(value) => Some(value),
      Err((current, current_scheme)) if current == *buf && current_scheme == scheme => match decoded {
        Some(obj) => Some(self.obj.insert(obj).clone()),
        None => {
          self.buf_valid = false;
          Some(BlsValue::invalid())
        }
      },
      Err(_) => None,
    }
  }

  /// `GetHash()`, which refreshes the buffer exactly as serializing under
  /// the captured scheme does.
  fn serialize_hash(&mut self) -> Hash256 {
    let buf = self.serialize(self.scheme);
    Hash256::from_lendian(Sha256d::hash(&buf).to_byte_array())
  }
}

impl<K: BlsWirePoint<N>, const N: usize> BlsLazy<K, N> {
  /// Core's default object, which captures the scheme it is built under and
  /// serializes as zeros.
  pub fn new(scheme: BlsSchemeKind) -> Self {
    Self::from_state(LazyState {
      buf: [0u8; N],
      buf_valid: false,
      scheme,
      obj: None,
    })
  }

  /// Keeps raw bytes and the scheme `source` picks, Core's `Unserialize`.
  pub fn from_bytes(bytes: &[u8; N], source: BlsSchemeSource) -> Self {
    Self::from_state(LazyState {
      buf: *bytes,
      buf_valid: !is_zero(bytes),
      scheme: source.kind(),
      obj: None,
    })
  }

  /// Holds a decoded object under `scheme`, Core's `Set` on a new object.
  ///
  /// Takes a bare scheme, as Core's `Set` takes a flag value rather than a
  /// decode rule. [`Self::new`] does too, standing in for Core's global flag.
  pub fn from_value(value: BlsValue<K, N>, scheme: BlsSchemeKind) -> Self {
    Self::from_state(LazyState {
      buf: [0u8; N],
      buf_valid: false,
      scheme,
      obj: Some(value),
    })
  }

  fn from_state(state: LazyState<K, N>) -> Self {
    Self {
      state: Mutex::new(state),
    }
  }

  /// Replaces the object, Core's `Set`.
  pub fn set(&mut self, value: BlsValue<K, N>, scheme: BlsSchemeKind) {
    let state = self.state.get_mut();
    state.buf_valid = false;
    state.scheme = scheme;
    state.obj = Some(value);
  }

  /// Decodes on first use, Core's `Get`, with no fallback to the other
  /// scheme.
  ///
  /// The object is valid only if the raw bytes are canonical under the
  /// captured scheme. Otherwise the object is invalid from then on and
  /// serializes as zeros.
  ///
  /// A legacy point comes without its subgroup test, which most callers never
  /// need. Before a verification, call [`Self::resolved`].
  ///
  /// Decoding runs outside the object's lock, so no caller waits out
  /// another's decompression. Concurrent first calls may each decode; the
  /// first result published is kept. Changes made meanwhile through other
  /// shared references restart the call, keeping Core's order of effects.
  pub fn get(&self) -> BlsValue<K, N> {
    loop {
      let (buf, scheme) = match self.state.lock().cached() {
        Ok(value) => return value,
        Err(input) => input,
      };
      let decoded = BlsValue::from_canonical(&buf, scheme);
      if let Some(value) = self.state.lock().publish(&buf, scheme, decoded) {
        return value;
      }
    }
  }

  /// [`Self::get`], with a legacy point's subgroup test run once and its
  /// outcome kept in this object and its later clones
  /// ([`BlsValue::resolve`]).
  ///
  /// For a field that several verifications read. The test runs outside the
  /// object's lock, so concurrent first calls may each run it.
  pub fn resolved(&self) -> BlsValue<K, N> {
    let mut value = self.get();
    if value.resolve() {
      // Only `&mut self` replaces an object once there is one.
      if let Some(obj) = &mut self.state.lock().obj {
        *obj = value.clone();
      }
    }
    value
  }

  /// Serializes under the captured scheme, Core's `Serialize(s)`.
  pub fn to_bytes(&self) -> [u8; N] {
    let mut state = self.state.lock();
    let scheme = state.scheme;
    state.serialize(scheme)
  }

  /// Serializes under `scheme`, Core's `Serialize(s, scheme)`.
  ///
  /// Under a scheme other than the captured one the object adopts `scheme`.
  /// Before a successful [`Self::get`] that serializes zeros and discards the
  /// raw bytes. The default object, or one whose [`Self::get`] failed,
  /// serializes zeros and keeps its captured scheme.
  pub fn to_bytes_as(&self, scheme: BlsSchemeKind) -> [u8; N] {
    self.state.lock().serialize(scheme)
  }

  /// The hash of the serialization under the captured scheme, Core's
  /// `GetHash`. It covers the raw bytes before any [`Self::get`].
  pub fn serialize_hash(&self) -> Hash256 {
    self.state.lock().serialize_hash()
  }

  /// The captured scheme, Core's `IsLegacy`.
  pub fn scheme(&self) -> BlsSchemeKind {
    self.state.lock().scheme
  }

  /// Replaces the captured scheme and nothing else, Core's `SetLegacy`.
  pub fn set_scheme(&mut self, scheme: BlsSchemeKind) {
    self.state.get_mut().scheme = scheme;
  }
}

/// Core's copy assignment, which carries raw bytes only while current.
impl<K: BlsWirePoint<N>, const N: usize> Clone for BlsLazy<K, N> {
  fn clone(&self) -> Self {
    let state = self.state.lock();
    Self::from_state(LazyState {
      buf: if state.buf_valid { state.buf } else { [0u8; N] },
      buf_valid: state.buf_valid,
      scheme: state.scheme,
      obj: state.obj.clone(),
    })
  }
}

impl<K: BlsWirePoint<N>, const N: usize> Debug for BlsLazy<K, N> {
  fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
    let state = self.state.lock();
    f.debug_struct("BlsLazy")
      .field("buf", &state.buf.as_hex())
      .field("buf_valid", &state.buf_valid)
      .field("scheme", &state.scheme)
      .field("obj", &state.obj)
      .finish()
  }
}

/// Core's `operator==`, which may call [`BlsLazy::get`] on both sides.
///
/// Default objects equal each other only. Current bytes in the same scheme
/// compare as bytes, decoded objects as objects. Anything else decodes both
/// sides and compares the results. A failed decode makes that side serialize
/// as zeros afterwards, so compare lazy fields only where Core does.
impl<K: BlsWirePoint<N>, const N: usize> PartialEq for BlsLazy<K, N> {
  fn eq(&self, other: &Self) -> bool {
    if core::ptr::eq(self, other) {
      return true;
    }
    {
      // Address order keeps two concurrent comparisons from deadlocking. The
      // checks below are symmetric, so the order does not affect them.
      let (first, second) = if (self as *const Self) < (other as *const Self) {
        (self, other)
      } else {
        (other, self)
      };
      let (a, b) = (first.state.lock(), second.state.lock());

      if a.is_default() || b.is_default() {
        return a.is_default() && b.is_default();
      }
      if a.buf_valid && b.buf_valid && a.scheme == b.scheme {
        return a.buf == b.buf;
      }
      if let (Some(x), Some(y)) = (&a.obj, &b.obj) {
        return x == y;
      }
    }
    self.get() == other.get()
  }
}

#[cfg(test)]
mod tests {
  use super::super::tests::{G1_OFF_SUBGROUP_CHIA, G2_OFF_SUBGROUP_CHIA};
  use super::super::wrap_codec::BlsPoint;
  use super::*;

  use hex_conservative::hex;

  /// A subgroup point canonical under both schemes, the corpus's first
  /// `sub_100` public key.
  const SUB_100: [u8; BLS_PK_LEN] =
    hex!("882354ca87df4bd93d56cec15993eee030cf147a98494e452b958dff9cb8c52e050bc202f5bc781cd06216c3c3a59bf8");

  fn pending(lazy: &BlsLazyPk) -> ([u8; BLS_PK_LEN], BlsSchemeKind) {
    let cached = lazy.state.lock().cached();
    assert!(cached.is_err(), "a fresh object must need decoding");
    cached.err().unwrap_or(([0u8; BLS_PK_LEN], BlsSchemeKind::Basic))
  }

  /// Serializing under the other scheme while a `get` decodes discards that
  /// decode; the restarted `get` sees the zeroed bytes, as after Core's
  /// `Serialize` then `Get`.
  #[test]
  fn get_restarts_after_a_concurrent_serialization() {
    let lazy = BlsLazyPk::from_bytes(&SUB_100, BlsSchemeSource::Version(BlsSchemeKind::Legacy));
    let (buf, scheme) = pending(&lazy);
    let decoded = BlsValue::from_canonical(&buf, scheme);
    assert!(decoded.is_some());

    assert_eq!(lazy.to_bytes_as(BlsSchemeKind::Basic), [0u8; BLS_PK_LEN]);
    assert!(lazy.state.lock().publish(&buf, scheme, decoded).is_none());
    assert!(!lazy.get().is_valid());
    assert_eq!(lazy.to_bytes(), [0u8; BLS_PK_LEN]);
  }

  /// Two first calls that both decode keep the first object published.
  #[test]
  fn concurrent_first_gets_keep_one_object() {
    let lazy = BlsLazyPk::from_bytes(&SUB_100, BlsSchemeSource::Version(BlsSchemeKind::Basic));
    let (buf, scheme) = pending(&lazy);
    let (first, second) = (
      BlsValue::from_canonical(&buf, scheme),
      BlsValue::from_canonical(&buf, scheme),
    );

    let published = lazy.state.lock().publish(&buf, scheme, first);
    assert!(published.as_ref().is_some_and(BlsValue::is_valid));
    assert_eq!(lazy.state.lock().publish(&buf, scheme, second), published);
    assert_eq!(lazy.state.lock().cached().ok(), published);
  }

  /// `get` leaves a legacy point untested. After `resolved` it counts as
  /// tested, in the subgroup or outside it, for `get` and clones too, and it
  /// equals and serializes as before.
  fn assert_resolved_keeps_the_test<K: BlsWirePoint<N, Point = BlsPoint<A>>, A, const N: usize>(
    bytes: &[u8; N],
    usable: bool,
  ) {
    let lazy = BlsLazy::<K, N>::from_bytes(bytes, BlsSchemeSource::Version(BlsSchemeKind::Legacy));
    let untested = lazy.get();
    assert!(untested.is_valid());
    assert!(matches!(untested.point(), Some(BlsPoint::OnCurve(_))));
    let mut once = untested.clone();
    assert!(once.resolve(), "the first call runs the test");
    assert!(!once.resolve(), "a later call must not");
    let before = lazy.clone();
    let resolved = lazy.resolved();
    let first = BlsLazy::<K, N>::from_bytes(bytes, BlsSchemeSource::Version(BlsSchemeKind::Legacy));
    assert!(first.resolved() == resolved);
    assert!(!first.get().resolve(), "a first call keeps the outcome too");
    for value in [&resolved, &lazy.get(), &lazy.clone().get(), &lazy.resolved()] {
      assert_eq!(matches!(value.point(), Some(BlsPoint::Usable(_))), usable);
      assert_eq!(matches!(value.point(), Some(BlsPoint::OffSubgroup(_))), !usable);
      assert_eq!(value.to_bytes(BlsSchemeKind::Legacy), *bytes);
      assert!(*value == untested);
    }
    assert!(matches!(before.get().point(), Some(BlsPoint::OnCurve(_))));
    assert!(before == lazy);
    assert_eq!(lazy.to_bytes(), *bytes);
  }

  #[test]
  fn resolved_keeps_the_subgroup_test() {
    assert_resolved_keeps_the_test::<G1, _, BLS_PK_LEN>(&SUB_100, true);
    assert_resolved_keeps_the_test::<G1, _, BLS_PK_LEN>(&G1_OFF_SUBGROUP_CHIA, false);
    assert_resolved_keeps_the_test::<G2, _, BLS_SIG_LEN>(&G2_OFF_SUBGROUP_CHIA, false);
  }

  /// An object that was set is tested whatever the field's scheme, and an
  /// invalid one keeps its element and stays invalid.
  #[test]
  fn resolved_tests_an_object_that_was_set() {
    let good = BlsLazyPk::from_bytes(&SUB_100, BlsSchemeSource::Version(BlsSchemeKind::Legacy)).get();
    let mut retained = good.clone();
    retained.invalidate();
    for (value, valid) in [(good, true), (retained, false)] {
      assert!(matches!(value.parts().1, BlsPoint::OnCurve(_)));
      let lazy = BlsLazyPk::from_value(value.clone(), BlsSchemeKind::Basic);
      for kept in [lazy.resolved(), lazy.get()] {
        assert!(matches!(kept.parts().1, BlsPoint::Usable(_)));
        assert_eq!(kept.parts().0, value.parts().0);
        assert_eq!(kept.is_valid(), valid);
        assert!(kept == value);
      }
      assert_eq!(lazy.to_bytes() == [0u8; BLS_PK_LEN], !valid);
    }
  }

  /// Without an untested point `resolved` is `get`: a failed decode, the
  /// default object, an invalid one that was set, and a basic field.
  #[test]
  fn resolved_is_get_without_an_untested_point() {
    let (legacy, basic) = (BlsSchemeKind::Legacy, BlsSchemeKind::Basic);
    let fresh = |bytes: &[u8; BLS_PK_LEN], scheme| BlsLazyPk::from_bytes(bytes, BlsSchemeSource::Version(scheme));
    let good = fresh(&SUB_100, legacy).get();
    let same = |make: &dyn Fn() -> BlsLazyPk| {
      let (one, other) = (make(), make());
      assert!(one.resolved() == other.get());
      assert_eq!(one.to_bytes(), other.to_bytes());
      assert!(one == other);
    };
    same(&|| fresh(&[0xff; BLS_PK_LEN], legacy));
    same(&|| fresh(&[0; BLS_PK_LEN], legacy));
    same(&|| BlsLazyPk::new(basic));
    same(&|| BlsLazyPk::from_value(BlsValue::invalid(), basic));
    same(&|| fresh(&good.to_bytes(basic), basic));
    assert!(!fresh(&good.to_bytes(basic), basic).get().resolve());
  }

  /// A failed decode published first makes later calls return the invalid
  /// object without decoding.
  #[test]
  fn failed_decode_published_first_wins() {
    let lazy = BlsLazyPk::from_bytes(&SUB_100, BlsSchemeSource::Version(BlsSchemeKind::Basic));
    let (buf, scheme) = pending(&lazy);
    let decoded = BlsValue::from_canonical(&buf, scheme);

    let failed = lazy.state.lock().publish(&buf, scheme, None);
    assert_eq!(failed, Some(BlsValue::invalid()));
    assert_eq!(lazy.state.lock().publish(&buf, scheme, decoded), failed);
    assert_eq!(lazy.to_bytes(), [0u8; BLS_PK_LEN]);
  }
}
