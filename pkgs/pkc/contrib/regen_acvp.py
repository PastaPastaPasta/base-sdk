#!/usr/bin/env python3
# coding: latin-1

#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""Write the SLH-DSA corpora from the pinned NIST ACVP-Server commit.

Fetches the files read here from `third_party/acvp-server` and copies from
each the test group the crate implements, with its hex in lowercase. The
corpora are written only when every group is found.

Usage:

  ./pkgs/pkc/contrib/regen_acvp.py
  ./pkgs/pkc/contrib/regen_acvp.py --corpus /tmp/acvp
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

from common import fetch_submodule, git_out, submodule_pin, write_atomic

HERE = Path(__file__).resolve().parent

# The repository root, which holds the submodule's pin.
ROOT = HERE.parents[2]

# The submodule pinned at the commit the corpora are copied from.
SUBMODULE = ROOT / "third_party" / "acvp-server"

# Where the corpora are written by default.
CORPUS = HERE.parent / "corpus"

# The parameter set the crate implements.
PARAMETER_SET = "SLH-DSA-SHA2-128s"

# A string of hex digits.
HEX = re.compile(r"[0-9A-Fa-f]*")


@dataclass(frozen=True)
class Source:
  """A corpus and the test group of a published file it copies."""

  corpus: str
  algorithm: str
  fields: dict[str, object]

  @property
  def path(self) -> str:
    return f"gen-val/json-files/{self.algorithm}/internalProjection.json"


SOURCES = [
  Source(
    "slhdsa_sha2_128s_keygen",
    "SLH-DSA-keyGen-FIPS205",
    {},
  ),
  Source(
    "slhdsa_sha2_128s_sign",
    "SLH-DSA-sigGen-FIPS205",
    {
      "deterministic": True,
      "signatureInterface": "external",
      "preHash": "pure",
    },
  ),
  Source(
    "slhdsa_sha2_128s_verify",
    "SLH-DSA-sigVer-FIPS205",
    {"signatureInterface": "external", "preHash": "pure"},
  ),
]


class RegenError(Exception):
  """A step that failed."""


def pinned_commit() -> str:
  """Return the staged pin, fetching it into the submodule if needed."""
  path = SUBMODULE.relative_to(ROOT).as_posix()
  pin = submodule_pin(ROOT, path)
  fetch_submodule(ROOT, path, pin, [f"/{s.path}" for s in SOURCES])
  print(f"regen_acvp: writing from {pin}", file=sys.stderr)
  return pin


def group(source: Source, pin: str) -> dict[str, object]:
  """Return the one test group *source* copies from its file at *pin*.

  The file is read from the pinned commit, whatever the submodule has
  checked out.
  """
  spec = f"{pin}:{source.path}"
  data = json.loads(git_out(SUBMODULE, "show", spec))
  want = {"parameterSet": PARAMETER_SET, **source.fields}
  found = [
    g
    for g in data["testGroups"]
    if all(g.get(k) == v for k, v in want.items())
  ]
  if len(found) != 1:
    raise RegenError(f"{source.path} has {len(found)} groups matching {want}")
  return found[0]


def lowercase(value: object) -> object:
  """Return *value* with every hex string in it in lowercase."""
  if isinstance(value, dict):
    return {k: lowercase(v) for k, v in value.items()}
  if isinstance(value, list):
    return [lowercase(v) for v in value]
  if isinstance(value, str) and HEX.fullmatch(value):
    return value.lower()
  return value


def render(tg: dict[str, object]) -> str:
  """Render a corpus holding the group *tg*, its hex in lowercase."""
  return json.dumps({"testGroups": [lowercase(tg)]}, indent=2) + "\n"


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
  pin = pinned_commit()
  output = {s.corpus: render(group(s, pin)) for s in SOURCES}
  args.corpus.mkdir(parents=True, exist_ok=True)
  for name, text in output.items():
    write_atomic(args.corpus / f"{name}.json5", text.encode())


if __name__ == "__main__":
  try:
    main()
  except (RegenError, RuntimeError, OSError, KeyError, ValueError) as err:
    sys.exit(f"regen_acvp: {err}")
