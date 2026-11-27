//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Governance sync messages.

use crate::codec::codec_p2p;
use crate::msg::FilterLoad;

use dash_num::Hash256;
use dash_types::type_id::TypeId;
use getset::{CopyGetters, Getters};

codec_p2p! {
/// Requests governance objects and votes from a peer, the `govsync`
/// payload.
///
/// When `object_hash` is zero, the peer responds with all governance
/// objects. When non-zero, it responds with votes for that
/// specific object.
#[derive(Clone, CopyGetters, Debug, Eq, Getters, Hash, PartialEq, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct GovSync {
  /// Object hash (zero for full sync).
  #[cfg_attr(feature = "serde", serde(rename = "hash"))]
  #[getset(get_copy = "pub")]
  object_hash: Hash256,
  /// Core's `CBloomFilter`, as `filterload` carries it (an empty one asks
  /// for no filtering).
  ///
  /// Core reads the hash and the filter apart: a payload too short for the
  /// hash (32 bytes) is only logged, while any failure to read the filter,
  /// and one not [`FilterLoad::is_within_size_constraints`], scores the peer
  /// 100. The node tells the reads apart by the payload's length.
  #[getset(get = "pub")]
  bloom_filter: FilterLoad,
}
}

/// Core's `COMPACT_SIG_SIZE`, an ECDSA vote signature.
pub const VOTE_ECDSA_SIG_LEN: usize = 65;

/// Core's `BLS_SIG_SIZE`, a BLS vote signature.
pub const VOTE_BLS_SIG_LEN: usize = 96;
