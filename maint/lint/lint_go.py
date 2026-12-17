#!/usr/bin/env python3
# coding: latin-1

#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""Lint every Go module against pinned golangci-lint."""

from __future__ import annotations

import subprocess
import sys
from typing import TYPE_CHECKING

from common import (
  RETCODE_ERR,
  RETCODE_PASS,
  RETCODE_SKIP,
  repo_files,
  require_bin,
  root_dir,
)

if TYPE_CHECKING:
  from pathlib import Path


def tool_path(go: str, tools: Path, name: str) -> str:
  """Build the tool *name* that the module *tools* pins and return its path.

  `go tool` exits with success when a signal kills the tool it runs, so the
  caller runs the program itself.
  """
  return subprocess.run(  # noqa: S603
    [go, "-C", str(tools.parent), "tool", "-n", name],
    check=True,
    stdout=subprocess.PIPE,
    text=True,
  ).stdout.strip()


def main() -> int:
  try:
    go = require_bin("go")
  except FileNotFoundError as e:
    print(f"{e}, skipping", file=sys.stderr)
    return RETCODE_SKIP

  repo_root = root_dir()
  tools = repo_root / "maint" / "go" / "go.mod"
  config = repo_root / "maint" / ".golangci.yml"
  try:
    golangci_lint = tool_path(go, tools, "golangci-lint")
  except subprocess.CalledProcessError as e:
    print(f"golangci-lint does not build: {e}", file=sys.stderr)
    return RETCODE_ERR
  found = repo_files(
    repo_root, ":(glob)**/go.mod", ":(exclude)third_party/**",
  )
  modules = [p.parent for p in found if p != tools]
  print(f"checking {len(modules)} Go module(s)")
  failed = False
  for module in modules:
    result = subprocess.run(  # noqa: S603
      [
        golangci_lint,
        "run",
        f"--config={config}",
        "./...",
      ],
      check=False,
      cwd=str(module),
    )
    failed = failed or result.returncode != 0
  return RETCODE_ERR if failed else RETCODE_PASS


if __name__ == "__main__":
  try:
    sys.exit(main())
  except Exception as exc:  # noqa: BLE001
    print(exc, file=sys.stderr)
    sys.exit(RETCODE_ERR)
