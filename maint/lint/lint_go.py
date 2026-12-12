#!/usr/bin/env python3
# coding: latin-1

#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""Lint every Go module against pinned golangci-lint."""

from __future__ import annotations

import os
import subprocess
import sys

from common import (
  RETCODE_ERR,
  RETCODE_PASS,
  RETCODE_SKIP,
  repo_files,
  require_bin,
  root_dir,
)


def main() -> int:
  try:
    go = require_bin("go")
  except FileNotFoundError as e:
    print(f"{e}, skipping", file=sys.stderr)
    return RETCODE_SKIP

  repo_root = root_dir()
  tools = repo_root / "maint" / "go" / "go.mod"
  config = repo_root / "maint" / ".golangci.yml"
  cache = repo_root / ".cache"
  env = {
    **os.environ,
    "GOPATH": str(cache / "go"),
    "GOMODCACHE": str(cache / "go" / "mod"),
    "GOCACHE": str(cache / "go" / "build"),
    "GOLANGCI_LINT_CACHE": str(cache / "golangci-lint"),
    "GOFLAGS": "-modcacherw",
  }

  found = repo_files(
    repo_root, ":(glob)**/go.mod", ":(exclude)third_party/**",
  )
  modules = [p.parent for p in found if p != tools]
  print(f"checking {len(modules)} Go module(s)")
  failed = False
  for module in modules:
    result = subprocess.run(  # noqa: S603
      [
        go,
        "tool",
        f"-modfile={tools}",
        "golangci-lint",
        "run",
        f"--config={config}",
        "./...",
      ],
      check=False,
      cwd=str(module),
      env=env,
    )
    failed = failed or result.returncode != 0
  return RETCODE_ERR if failed else RETCODE_PASS


if __name__ == "__main__":
  try:
    sys.exit(main())
  except Exception as exc:  # noqa: BLE001
    print(exc, file=sys.stderr)
    sys.exit(RETCODE_ERR)
