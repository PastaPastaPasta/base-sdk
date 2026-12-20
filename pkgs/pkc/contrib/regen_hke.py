#!/usr/bin/env python3
# coding: latin-1

#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""Write the HKE envelope corpus from the pinned ELIP-0222 reference.

Usage:

  ./pkgs/pkc/contrib/regen_hke.py
  ./pkgs/pkc/contrib/regen_hke.py --corpus /tmp/hke
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from common import fetch_submodule, git_out, submodule_pin, write_atomic
from tlslite.utils import python_aesgcm
from tlslite.utils.cryptomath import HKDF_expand

if TYPE_CHECKING:
  from types import ModuleType

HERE = Path(__file__).resolve().parent

# The repository root, which holds the submodule's pin.
ROOT = HERE.parents[2]

# The submodule pinned at the commit holding the reference.
SUBMODULE = ROOT / "third_party" / "elips"

# The reference and its vectors, relative to the submodule.
REFERENCE = "elip-0222"

# Where the corpus is written by default.
CORPUS = HERE.parent / "corpus"

# The HKDF-SHA256 info string, which versions the envelope.
LABEL = b"UG-envelope/aes256gcm/v1"

# AES-256-GCM key and nonce lengths.
KEY_LEN = 32
NONCE_LEN = 12

# Plaintext lengths, one per valid vector, around the AES block size.
LENGTHS = (0, 1, 15, 16, 17, 31, 32, 33, 64, 1000)


class RegenError(Exception):
  """A step that failed."""


def reference() -> ModuleType:
  """Return the reference module, checked out at the staged pin."""
  path = SUBMODULE.relative_to(ROOT).as_posix()
  pin = submodule_pin(ROOT, path)
  fetch_submodule(ROOT, path, pin, [f"/{REFERENCE}/"])
  head = git_out(SUBMODULE, "rev-parse", "HEAD")
  if head != pin:
    raise RegenError(f"{path} has {head} checked out, not its pin {pin}")
  print(f"regen_hke: writing from {pin}", file=sys.stderr)
  sys.path.insert(0, str(SUBMODULE / REFERENCE))
  # The submodule stays as checked out, without bytecode caches.
  sys.dont_write_bytecode = True
  import hke

  return hke


def seal(shared: bytes, plaintext: bytes, aad: bytes) -> bytes:
  """Seal *plaintext* and *aad* under the key and nonce *shared* derives."""
  length = KEY_LEN + NONCE_LEN
  okm = HKDF_expand(bytearray(shared), bytearray(LABEL), length, "sha256")
  key, nonce = okm[:KEY_LEN], okm[KEY_LEN:]
  return bytes(python_aesgcm.new(key).seal(nonce, plaintext, aad))


def envelope(hke: ModuleType, index: int, vector: dict) -> dict[str, str]:
  """Return the envelope of the valid vector *vector* at *index*."""
  given, expected = vector["given"], vector["expected"]
  msk = bytes.fromhex(given["msk"])
  _, _, point, ek = hke.expandDecapsulationKey(msk)
  shared, (e_bytes, c) = hke.EncapsDerand(
    hke.cbytes(point), ek, int(given["e"], 16), bytes.fromhex(given["m"])
  )
  derived = {"K": shared.hex(), "E_bytes": e_bytes.hex(), "c": c.hex()}
  for name, value in derived.items():
    if value != expected[name]:
      raise RegenError(f"valid vector {index} has another {name}")
  plaintext = bytes(i % 256 for i in range(LENGTHS[index]))
  aad = bytes(range(index)) if index % 2 else b""
  sealed = seal(shared, plaintext, aad)
  return {
    "msk": msk.hex(),
    "shared": shared.hex(),
    "aad": aad.hex(),
    "plaintext": plaintext.hex(),
    "envelope": (c + e_bytes + sealed).hex(),
  }


def render(hke: ModuleType) -> str:
  """Render the corpus, one envelope per valid ELIP-0222 vector."""
  path = SUBMODULE / REFERENCE / "vectors.json"
  valid = json.loads(path.read_text())["valid"]
  if len(valid) != len(LENGTHS):
    want, found = len(LENGTHS), len(valid)
    raise RegenError(f"expected {want} valid vectors, found {found}")
  envelopes = [envelope(hke, i, v) for i, v in enumerate(valid)]
  return json.dumps({"envelopes": envelopes}, indent=2) + "\n"


def parse_args() -> argparse.Namespace:
  parser = argparse.ArgumentParser(
    description=__doc__.splitlines()[0] if __doc__ else None
  )
  parser.add_argument(
    "--corpus",
    type=Path,
    default=CORPUS,
    help="directory to write the corpus to, by default the crate's",
  )
  return parser.parse_args()


def main() -> None:
  args = parse_args()
  text = render(reference())
  args.corpus.mkdir(parents=True, exist_ok=True)
  write_atomic(args.corpus / "hke_envelope.json5", text.encode())


if __name__ == "__main__":
  try:
    main()
  except (RegenError, RuntimeError, OSError, KeyError, ValueError) as err:
    sys.exit(f"regen_hke: {err}")
