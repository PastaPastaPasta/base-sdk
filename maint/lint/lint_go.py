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
import tempfile
from pathlib import Path

from common import (
  RETCODE_ERR,
  RETCODE_PASS,
  RETCODE_SKIP,
  repo_files,
  require_bin,
  root_dir,
)


def _quote(argument: str) -> str:
  """Return *argument* as one word of `CGO_CFLAGS`, in a quote it lacks."""
  return f"'{argument}'" if '"' in argument else f'"{argument}"'


def header_env(repo_root: Path, pc_dir: Path) -> dict[str, str]:
  """Return an environment that type checks each C binding from its headers.

  Type checking a cgo package reads headers only, so each pkg-config
  definition in *pc_dir* is empty and stands in for an installed library.
  Go caches a package by `CGO_CFLAGS` but not by what pkg-config returns, so
  the headers go there and a later build links the library.
  """
  includes = [repo_root / "meta" / "ffi" / "include"]
  for include in sorted(repo_root.glob("pkgs/*/ffi/c/include")):
    includes.append(include)
    crate = "dash-" + include.parents[2].name.replace("_", "-")
    (pc_dir / f"{crate}.pc").write_text(
      f"Name: {crate}\n"
      "Description: stand-in for type checking\n"
      "Version: 0.0.0\n",
      encoding="latin-1",
    )
  return {
    **os.environ,
    "CGO_CFLAGS": " ".join(_quote(f"-I{include}") for include in includes),
    "PKG_CONFIG_PATH": str(pc_dir),
  }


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
  with tempfile.TemporaryDirectory(prefix="pkgconfig-") as pcs:
    env = header_env(repo_root, Path(pcs))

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
