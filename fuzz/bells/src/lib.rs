//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Properties `bells` keeps on any input, over each of its curves.

mod aggregate;
mod common;
mod decode;
mod field;
mod keygen;
mod recover;
mod scalar;
mod threshold;
mod verify;

pub use aggregate::aggregate;
pub use decode::decode;
pub use field::field;
pub use keygen::keygen;
pub use recover::recover;
pub use scalar::scalar;
pub use threshold::threshold;
pub use verify::verify;

/// Runs the generic property `$property` over the curve that the first byte
/// of `$data` picks, on the bytes after it. A new curve takes one line in
/// the `@curves` arm.
#[macro_export]
macro_rules! per_curve {
  (@curves $($property:ident)::+) => {
    [
      $($property)::+::<bells::p509::Params> as fn(&[u8]),
    ]
  };
  ($($property:ident)::+, $data:expr) => {{
    let curves: &[fn(&[u8])] = &$crate::per_curve!(@curves $($property)::+);
    if let Some((first, rest)) = $data.split_first() {
      curves[usize::from(*first) % curves.len()](rest);
    }
  }};
}

/// Copies the start of `data` into a representation, none when too short.
fn repr<R: Default + AsMut<[u8]>>(data: &[u8]) -> Option<R> {
  let mut repr = R::default();
  let len = repr.as_mut().len();
  repr.as_mut().copy_from_slice(data.get(..len)?);
  Some(repr)
}
