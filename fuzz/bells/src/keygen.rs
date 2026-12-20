//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Key generation, signing and proofs of possession.

use bells::scheme::{PublicKey, SecretKey, Signature};
use bells::{Bls24Params, Error};
use digest::Digest;

/// Bytes of keying material KeyGen requires.
const IKM_BYTES: usize = 32;

/// The string whose hash is the salt of KeyGen when none is given.
const DEFAULT_SALT: &[u8] = b"BLS-SIG-KEYGEN-SALT-";

/// Keys from any keying material sign, prove possession and read back, and
/// KeyGen salts with the hash of [`DEFAULT_SALT`] by default.
pub fn keygen<P: Bls24Params>(data: &[u8]) {
  let Some((&len, rest)) = data.split_first() else {
    return;
  };
  let (ikm, message) = rest.split_at(usize::from(len).min(rest.len()));
  let sk = SecretKey::<P>::key_gen(ikm, None, b"");
  if ikm.len() < IKM_BYTES {
    assert_eq!(sk.err(), Some(Error::KeyMaterialTooShort));
    return;
  }
  let Ok(sk) = sk else {
    panic_refused(ikm.len());
  };
  let default = <P::KeyHash as Digest>::digest(DEFAULT_SALT);
  let salted = SecretKey::<P>::key_gen(ikm, Some(&default), b"");
  assert!(salted.is_ok_and(|salted| salted == sk), "the default salt");
  let other = SecretKey::<P>::key_gen(ikm, Some(message), message);
  assert!(other.is_ok(), "KeyGen takes any salt and key info");
  let pk = sk.public_key();
  let sig = sk.sign(message);
  assert_eq!(pk.validate(), Ok(()), "a derived key is no point at infinity");
  assert_eq!(pk.verify(message, &sig), Ok(()), "a signature verifies");
  assert_eq!(pk.verify_possession(&sk.prove_possession()), Ok(()), "a proof verifies");
  let signed = sk.sign(pk.to_bytes().as_ref());
  assert_eq!(
    pk.verify_possession(&signed),
    Err(Error::VerifyFailed),
    "a signature of the key fails as a proof"
  );
  assert_eq!(PublicKey::from_bytes(&pk.to_bytes()), Ok(pk));
  assert_eq!(Signature::from_bytes(&sig.to_bytes()), Ok(sig));
  assert_eq!(PublicKey::from(*pk.as_point()), pk, "a key of its point");
  assert_eq!(Signature::from(*sig.as_point()), sig, "a signature of its point");
  assert!(SecretKey::<P>::from_bytes(sk.to_bytes().as_ref()).is_ok_and(|read| read == sk));
}

#[expect(clippy::panic, reason = "a refused key is a finding")]
fn panic_refused(len: usize) -> ! {
  panic!("KeyGen refuses {len} bytes of keying material")
}
