#!/usr/bin/env python3
# coding: latin-1

#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""Check (and apply) RFC 166 styling for Nix definitions."""

from __future__ import annotations

import sys
from pathlib import Path

from common import (
  RETCODE_ERR,
  RETCODE_SKIP,
  declare_verbs,
  format_sources,
  format_verbs,
  formatted,
  optional_bin,
  root_dir,
)

SCRIPT = Path(__file__).stem


def main() -> int:
  args = declare_verbs(__doc__ or "", format_verbs("Nix file")).parse_args()

  nixfmt_bin = optional_bin("nixfmt")
  if nixfmt_bin is None:
    return RETCODE_SKIP

  repo_root = root_dir()
  fix = args.verb.startswith("apply")
  sources, scoped = format_sources(repo_root, args.verb, (".nix",))

  return formatted(
    SCRIPT,
    "Nix file",
    sources,
    lambda paths: [
      nixfmt_bin,
      *([] if fix else ["--check"]),
      *[str(p) for p in paths],
    ],
    fix=fix,
    scoped=scoped,
    cwd=repo_root,
  )


if __name__ == "__main__":
  try:
    sys.exit(main())
  except Exception as exc:  # noqa: BLE001
    print(exc, file=sys.stderr)
    sys.exit(RETCODE_ERR)
