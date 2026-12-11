#!/usr/bin/env python3
# coding: latin-1

#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""Print the KeyGen vectors of a curve as JSON.

KeyGen of draft-irtf-cfrg-bls-signature-07, section 2.3, over the constants
of `gen_bls24_curve.py`, from the standard library alone. Its HKDF is checked
against Wycheproof first. `regen.py` writes the output to `corpus`.

Usage:

  ./pkgs/bells/contrib/gen_keygen.py pkgs/bells/corpus/bls24_509_curve.json5
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sys
from pathlib import Path

CRATE = Path(__file__).resolve().parent.parent
WYCHEPROOF = CRATE.parent.parent / "third_party/wycheproof/testvectors_v1"

# The string whose hash is the default salt of KeyGen, and the salt of the
# versions of the draft before 4.
SALT = b"BLS-SIG-KEYGEN-SALT-"

# Inputs, with what each pins. KeyGen takes no fewer than 32 bytes, and the
# name of the crate stands for a key_info.
IKMS = [
  (bytes(range(32)), "the bytes 0 to 31"),
  (bytes([0xFF]) * 32, "32 bytes of 0xff"),
  (bytes(range(64)), "the bytes 0 to 63"),
]
KEY_INFOS = [(b"", "no key_info"), (b"bells", "a key_info")]
SALTS = [(None, "the default salt"), (SALT, "the salt before version 4")]


def load(path: Path) -> dict:
  """Read JSON whose comments fill lines of their own."""
  lines = path.read_text(encoding="latin-1").splitlines()
  return json.loads(
    "".join(x for x in lines if not x.lstrip().startswith("//"))
  )


class KeyGen:
  """KeyGen over the hash and the group order of one curve."""

  def __init__(self, curve: dict) -> None:
    self.hash = curve["key_hash"].replace("-", "").lower()
    self.r = int(curve["r"], 16)
    self.size, self.sk_bytes = curve["keygen_l"], curve["fr_bytes"]

  def extract(self, salt: bytes, ikm: bytes) -> bytes:
    """Return HKDF-Extract of RFC 5869, section 2.2."""
    return hmac.new(salt, ikm, self.hash).digest()

  def expand(self, prk: bytes, info: bytes, length: int) -> bytes:
    """Return HKDF-Expand of RFC 5869, section 2.3."""
    okm, block = b"", b""
    while len(okm) < length:
      message = block + info + bytes([len(okm) // len(prk) + 1])
      block = hmac.new(prk, message, self.hash).digest()
      okm += block
    return okm[:length]

  def check_hkdf(self) -> int:
    """Return the count of Wycheproof's valid vectors the HKDF reproduces."""
    vectors = WYCHEPROOF / f"hkdf_{self.hash}_test.json"
    checked = 0
    for group in json.loads(vectors.read_text())["testGroups"]:
      for test in group["tests"]:
        if test["result"] != "valid":
          continue
        prk = self.extract(
          bytes.fromhex(test["salt"]), bytes.fromhex(test["ikm"])
        )
        okm = self.expand(prk, bytes.fromhex(test["info"]), test["size"])
        if okm.hex() != test["okm"]:
          raise SystemExit(f"HKDF differs from Wycheproof tcId {test['tcId']}")
        checked += 1
    return checked

  def key_gen(self, ikm: bytes, salt: bytes | None, key_info: bytes) -> int:
    """Return KeyGen of draft-irtf-cfrg-bls-signature-07, section 2.3."""
    if salt is None:
      salt = hashlib.new(self.hash, SALT).digest()
    while True:
      prk = self.extract(salt, ikm + b"\x00")
      info = key_info + self.size.to_bytes(2, "big")
      sk = int.from_bytes(self.expand(prk, info, self.size), "big") % self.r
      if sk != 0:
        return sk
      salt = hashlib.new(self.hash, salt).digest()


def main() -> None:
  """Print the corpus."""
  scheme = KeyGen(load(Path(sys.argv[1])))
  checked = scheme.check_hkdf()
  print(f"HKDF matches {checked} Wycheproof vectors", file=sys.stderr)
  rows = [
    {
      "comment": f"{ikm_note}, {info_note}, {salt_note}",
      "ikm": ikm.hex(),
      "salt": None if salt is None else salt.hex(),
      "key_info": info.hex(),
      "sk": f"{scheme.key_gen(ikm, salt, info):0{2 * scheme.sk_bytes}x}",
    }
    for ikm, ikm_note in IKMS
    for salt, salt_note in SALTS
    for info, info_note in KEY_INFOS
  ]
  sys.stdout.write(json.dumps({"keygen": rows}, indent=2) + "\n")


if __name__ == "__main__":
  main()
