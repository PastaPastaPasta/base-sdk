//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! C bindings to BLS24-509 signatures.

mod envelope;
#[expect(unsafe_code, reason = "C ABI")]
mod exports;
mod public;
mod secret;
mod shared;
mod signature;

use crate::prelude::*;
use crate::status::Status;

/// Parses every item of a list, for operations that take references.
///
/// # Errors
///
/// Returns the first error `parse` returns.
fn parse_all<T, U>(items: &[T], parse: impl Fn(&T) -> Result<U, Status>) -> Result<Vec<U>, Status> {
  // One allocation holds every item, so each is dropped where it was parsed.
  let mut parsed = Vec::with_capacity(items.len());
  for item in items {
    parsed.push(parse(item)?);
  }
  Ok(parsed)
}
