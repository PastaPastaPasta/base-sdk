#!/usr/bin/env python3
# coding: latin-1

#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""Validate YAML files against the schema their modeline names."""

from __future__ import annotations

import hashlib
import http.client
import json
import re
import subprocess
import sys
import time
import urllib.request
from collections import defaultdict
from typing import TYPE_CHECKING

from common import (
  RETCODE_ERR,
  RETCODE_PASS,
  RETCODE_SKIP,
  optional_bin,
  relay,
  repo_files,
  root_dir,
  write_atomic,
)

if TYPE_CHECKING:
  from pathlib import Path

_MODELINE_RE = re.compile(r"^# yaml-language-server: \$schema=(\S+)$")


def _modeline(path: Path) -> str | None:
  """Return the schema URL *path* declares, or None without a modeline."""
  with path.open(encoding="utf-8") as f:
    match = _MODELINE_RE.match(f.readline().rstrip("\n"))
  return match.group(1) if match else None


# A copy older than this is fetched again, so upstream fixes reach the lint.
_SCHEMA_MAX_AGE_S = 24 * 60 * 60
_SCHEMA_MAX_BYTES = 4 * 1024 * 1024
_SCHEMA_TIMEOUT_S = 30


def _schema(repo_root: Path, url: str) -> Path:
  """Return the cached copy of the schema at *url*, fetching it if stale.

  A failed fetch falls back to a stale copy, so the lint runs offline once
  every schema has been fetched.
  """
  name = hashlib.sha256(url.encode()).hexdigest()[:16]
  path = repo_root / ".cache" / "schemas" / f"{name}.json"
  if path.is_file() and time.time() - path.stat().st_mtime < _SCHEMA_MAX_AGE_S:
    return path
  try:
    req = urllib.request.Request(url, headers={"User-Agent": "lint_yaml"})  # noqa: S310
    with urllib.request.urlopen(req, timeout=_SCHEMA_TIMEOUT_S) as response:  # noqa: S310
      data = response.read(_SCHEMA_MAX_BYTES + 1)
    if len(data) > _SCHEMA_MAX_BYTES:
      raise ValueError(f"exceeds {_SCHEMA_MAX_BYTES} bytes")
    json.loads(data)
  except (OSError, ValueError, http.client.HTTPException) as e:
    if not path.is_file():
      raise RuntimeError(f"fetching {url} failed ({e})") from e
    print(
      f"warning: fetching {url} failed ({e}), using a stale copy",
      file=sys.stderr,
    )
    return path
  path.parent.mkdir(parents=True, exist_ok=True)
  write_atomic(path, data)
  return path


def main() -> int:
  checker = optional_bin("check-jsonschema")
  if checker is None:
    return RETCODE_SKIP

  repo_root = root_dir()
  by_schema: dict[str, list[Path]] = defaultdict(list)
  for path in repo_files(repo_root, "*.yml", "*.yaml"):
    url = _modeline(path)
    if url is not None:
      by_schema[url].append(path)

  failed = False
  for url, paths in sorted(by_schema.items()):
    schema = _schema(repo_root, url)
    result = subprocess.run(  # noqa: S603
      [checker, "--schemafile", str(schema), *[str(p) for p in paths]],
      capture_output=True,
      check=False,
      cwd=str(repo_root),
      encoding="utf-8",
      errors="replace",
    )
    if result.returncode != 0:
      failed = True
      relay(result.stdout + result.stderr, repo_root, stream=sys.stderr)
  return RETCODE_ERR if failed else RETCODE_PASS


if __name__ == "__main__":
  try:
    sys.exit(main())
  except Exception as exc:  # noqa: BLE001
    print(exc, file=sys.stderr)
    sys.exit(RETCODE_ERR)
