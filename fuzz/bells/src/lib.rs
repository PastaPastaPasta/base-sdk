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

#[cfg(test)]
#[expect(clippy::expect_used, clippy::panic, reason = "test code")]
mod tests {
  use super::*;

  use rstest::rstest;

  use std::fs;
  use std::path::Path;

  /// Every input of the corpus of a target keeps its property on every
  /// curve, each named if its check panics.
  #[rstest]
  #[case::aggregate("aggregate", &per_curve!(@curves aggregate))]
  #[case::decode("decode", &per_curve!(@curves decode))]
  #[case::field("field", &per_curve!(@curves field))]
  #[case::keygen("keygen", &per_curve!(@curves keygen))]
  #[case::recover("recover", &per_curve!(@curves recover))]
  #[case::scalar("scalar", &per_curve!(@curves scalar))]
  #[case::threshold("threshold", &per_curve!(@curves threshold))]
  #[case::verify("verify", &per_curve!(@curves verify))]
  fn corpus_passes(#[case] target: &str, #[case] curves: &[fn(&[u8])]) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpora").join(target);
    let mut paths: Vec<_> = fs::read_dir(&dir)
      .unwrap_or_else(|err| panic!("reading {}: {err}", dir.display()))
      .map(|entry| entry.expect("corpus entry").path())
      .collect();
    paths.sort();
    assert!(!paths.is_empty(), "{} holds no inputs", dir.display());
    for path in paths {
      let input = fs::read(&path).expect("corpus input");
      eprintln!("input {}", path.display());
      for property in curves {
        property(input.get(1..).unwrap_or_default());
      }
    }
  }
}
