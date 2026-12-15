#!/usr/bin/env python3
# coding: latin-1

#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""Write the BLS24-509 corpora from the derivation of bells under SageMath.

Reads `pkgs/bells/corpus`, and signs, deals shares and aggregates over the
curve, hashing and pairing of `pkgs/bells/contrib/gen_sage.py`. Nothing is
written unless every corpus is computed.

Usage:

  ./pkgs/pkc/contrib/regen_bls24.py
  ./pkgs/pkc/contrib/regen_bls24.py --corpus /tmp/bls24
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

from common import fetch_submodule, git_out, submodule_pin, write_atomic

if TYPE_CHECKING:
  from types import ModuleType

  from gen_sage import Curve, Hasher, Pairer

HERE = Path(__file__).resolve().parent

# The repository root, which holds the submodules' pins.
ROOT = HERE.parents[2]

# The programs and the derivation of bells.
BELLS = ROOT / "pkgs" / "bells"

# The submodules `gen_sage.py` hashes and pairs by.
SUBMODULES = ("draft-irtf-cfrg-hash-to-curve", "snark-2-chains")

# Where the corpora are written by default.
CORPUS = HERE.parent / "corpus"

# Where SageMath keeps its state, which is ~/.sage when unset.
DOT_SAGE = ROOT / "target" / "bls24-corpus" / "sage"


class RegenError(Exception):
  """A step that failed."""


def sage() -> ModuleType:
  """Return `gen_sage.py`, with its submodules checked out at their pins."""
  for name in SUBMODULES:
    path = f"third_party/{name}"
    pin = submodule_pin(ROOT, path)
    fetch_submodule(ROOT, path, pin, ["/*"])
    head = git_out(ROOT / path, "rev-parse", "HEAD")
    if head != pin:
      raise RegenError(f"{path} has {head} checked out, not its pin {pin}")
    print(f"regen_bls24: {path} at {pin}", file=sys.stderr)
  os.environ.setdefault("DOT_SAGE", str(DOT_SAGE))
  sys.path.insert(0, str(BELLS / "contrib"))
  # The submodules and bells stay as checked out, without bytecode caches.
  sys.dont_write_bytecode = True
  import gen_sage

  return gen_sage


def signatures(
  s: ModuleType, c: Curve, hasher: Hasher, curve: dict, rows: dict
) -> dict:
  """Return SkToPk, Sign and PopProve of each key and message of *rows*."""
  out = {}
  for key, messages in rows.items():
    out[key] = {}
    for msg, row in messages.items():
      sk = int(s.given(row, "sk", key), 16)
      pk = c.encode_g2(sk * c.g2)
      sig = sk * hasher.hash(bytes.fromhex(msg), curve["sig_dst"])
      pop = sk * hasher.hash(bytes.fromhex(pk), curve["pop_dst"])
      out[key][msg] = {
        **row,
        "pk": pk,
        "sig": c.encode_g1(sig),
        "pop": c.encode_g1(pop),
      }
  return out


def thresholds(
  s: ModuleType, c: Curve, hasher: Hasher, curve: dict, rows: dict
) -> dict:
  """Return the shares of each polynomial of *rows* and what they recover.

  A share is the polynomial at its id over the scalars, and recovery sums the
  signature shares times their Lagrange coefficients at zero.
  """
  fr = s.GF(c.r)
  out: dict = {}
  for threshold, counts in rows.items():
    for count, row in counts.items():
      base = hasher.hash(bytes.fromhex(row["msg"]), curve["sig_dst"])
      coefficients = [fr(int(k, 16)) for k in row["coefficients"]]
      ids = [fr(int(i, 16)) for i in row["ids"]]
      shares = [sum(k * i**n for n, k in enumerate(coefficients)) for i in ids]
      sigs = [int(share) * base for share in shares]
      sig = int(coefficients[0]) * base
      recovered = c.g1_curve(0)
      for i, (x, share) in enumerate(zip(ids, sigs, strict=True)):
        weight = fr(1)
        for y in ids[:i] + ids[i + 1 :]:
          weight *= y / (y - x)
        recovered += int(weight) * share
      s.require(recovered == sig, "the shares do not recover the signature")
      out.setdefault(threshold, {})[count] = {
        "msg": row["msg"],
        "ids": row["ids"],
        "master_sks": row["coefficients"],
        "master_pks": [c.encode_g2(int(k) * c.g2) for k in coefficients],
        "sk_shares": [
          f"{int(share):0{2 * curve['fr_bytes']}x}" for share in shares
        ],
        "pk_shares": [c.encode_g2(int(share) * c.g2) for share in shares],
        "sig_shares": [c.encode_g1(sig_share) for sig_share in sigs],
        "sig": c.encode_g1(sig),
      }
  return out


def aggregates(
  c: Curve, hasher: Hasher, pairer: Pairer, curve: dict, rows: list
) -> list:
  """Return the sum of the signatures of *rows*, and the verdict on it.

  The listed pairs verify exactly when the product of their pairings is the
  pairing of the sum with the generator of G2.
  """
  out = []
  for row in rows:
    sig = c.g1_curve(0)
    for signer in row["signers"]:
      base = hasher.hash(bytes.fromhex(signer["msg"]), curve["sig_dst"])
      sig += int(signer["sk"], 16) * base
    pairs = [
      (
        hasher.hash(bytes.fromhex(listed["msg"]), curve["sig_dst"]),
        int(listed["sk"], 16) * c.g2,
      )
      for listed in row["listed"]
    ]
    holds = pairer.product([*pairs, (-sig, c.g2)]) == 1
    out.append(
      {
        "pks": [c.encode_g2(pk) for _, pk in pairs],
        "msgs": [listed["msg"] for listed in row["listed"]],
        "sig": c.encode_g1(sig),
        "out": "valid" if holds else "invalid",
      }
    )
  return out


def render(s: ModuleType) -> dict[str, str]:
  """Return the text of each corpus under its name."""
  from gen_bls24_curve import Derived, annotate

  members = Derived().input_members()
  curve, inputs = (
    s.load(BELLS / "corpus" / f"bls24_509_{kind}.json5")
    for kind in ("curve", "inputs")
  )
  c = s.Curve(curve)
  with tempfile.TemporaryDirectory() as build:
    hasher = s.Hasher(c, curve, Path(build))
    pairer = s.Pairer(c, curve)
    corpora = {
      "aggregate": aggregates(c, hasher, pairer, curve, inputs["aggregate"]),
      "sign": signatures(s, c, hasher, curve, inputs["sign"]),
      "threshold": thresholds(s, c, hasher, curve, inputs["threshold"]),
    }
  return {
    f"bls24_{name}": annotate(json.dumps({name: body}, sort_keys=True), members)
    for name, body in corpora.items()
  }


def parse_args() -> argparse.Namespace:
  parser = argparse.ArgumentParser(
    description=__doc__.splitlines()[0] if __doc__ else None
  )
  parser.add_argument(
    "--corpus",
    type=Path,
    default=CORPUS,
    help="directory to write the corpora to, by default the crate's",
  )
  return parser.parse_args()


def main() -> None:
  args = parse_args()
  s = sage()
  try:
    texts = render(s)
  except s.SageError as err:
    raise RegenError(str(err)) from err
  args.corpus.mkdir(parents=True, exist_ok=True)
  for name, text in texts.items():
    write_atomic(args.corpus / f"{name}.json5", text.encode())


if __name__ == "__main__":
  try:
    main()
  except (RegenError, RuntimeError, OSError) as err:
    sys.exit(f"regen_bls24: {err}")
