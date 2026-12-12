//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Signatures over BLS24 pairing-friendly curves.

#![no_std]
#![cfg_attr(
  target_pointer_width = "32",
  allow(
    long_running_const_eval,
    reason = "32-bit limbs make the curve constants slow to evaluate"
  )
)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

#[allow(unused_imports, reason = "ergonomic shim, exports may be unused")]
mod prelude;

pub mod util;

#[doc(hidden)]
pub mod __deps {
  pub use group;
}

#[doc(hidden)]
pub mod __private {
  #[cfg(feature = "__k24")]
  pub use crate::{
    field::{Element, SignedField},
    h2c::hash_to_g1,
    pairing::{final_exponentiation, miller_loop},
    params::{BaseField, ScalarField},
    tower::{Fp24, Fp4},
  };
}

cfg_if::cfg_if! {
  if #[cfg(feature = "__k24")] {
    mod curve;
    mod encoding;
    mod error;
    mod field;
    mod group;
    mod h2c;
    mod macros;
    mod monty;
    mod pairing;
    mod params;
    /// The seal of the traits only this crate implements.
    mod sealed {
      /// The sealing marker.
      pub trait Sealed {}
    }
    #[cfg(all(test, feature = "p509"))]
    #[expect(clippy::unwrap_used, reason = "test code")]
    mod tests;
    mod tower;

    #[cfg(feature = "p509")]
    pub mod p509;
    pub mod scheme;

    pub use error::Error;
    pub use group::{Point, G1, G2};
    pub use params::{Bls24Params, Twist};
  }
}
