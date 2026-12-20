#!/usr/bin/env python3
# coding: latin-1

#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""Validate and enforce constraints across Rust's build system, cargo.

taplo formats tracked TOML files except those excluded by 'maint/taplo.toml'.
A crate under 'pkgs/' without the 'dash-' prefix stands alone, so only its
dev-dependencies may name a 'dash-' crate.
"""

from __future__ import annotations

import sys
import tomllib
from pathlib import Path

from common import (
  DEFAULT_BASE,
  RETCODE_ERR,
  RETCODE_PASS,
  declare_verbs,
  format_sources,
  formatted,
  optional_bin,
  relay,
  repo_files,
  root_dir,
  run_captured,
  tally,
)

# Base name of this script (equivalent to argv[0]).
SCRIPT = Path(__file__).stem


def _check_format(
  repo_root: Path,
  sources: list[Path],
  *,
  fix: bool,
  scoped: bool,
) -> int | None:
  """Format or check *sources*, or None when taplo is absent."""
  taplo = optional_bin("taplo", "the format check")
  if taplo is None:
    return None

  def shorten(out: str, err: str) -> None:
    relay(out, repo_root)
    # Taplo reports the file count on stderr at INFO, so only the lines
    # that name a fault should be emitted.
    relay(
      err,
      repo_root,
      stream=sys.stderr,
      drop=lambda line: line.lstrip().startswith("INFO"),
    )

  return formatted(
    SCRIPT,
    "TOML file",
    sources,
    lambda paths: [
      taplo, "fmt",
      "--config", str(repo_root / "maint" / "taplo.toml"),
      *([] if fix else ["--check", "--diff"]),
      *[str(p) for p in paths],
    ],
    fix=fix,
    scoped=scoped,
    cwd=repo_root,
    output=shorten,
  )


def _check_deny(repo_root: Path) -> int | None:
  """Fail on a yanked or banned crate, or None when cargo-deny is absent."""
  deny_bin = optional_bin("cargo-deny", "the yanked and banned check")
  if deny_bin is None:
    return None

  print("checking yanked and banned: every crate the graph resolves")
  result = run_captured(
    [
      deny_bin,
      "check",
      "--hide-inclusion-graph",
      "advisories",
      "bans",
      "licenses",
    ],
    repo_root,
  )
  relay(result.stdout, repo_root)
  relay(result.stderr, repo_root, stream=sys.stderr)
  return RETCODE_PASS if result.returncode == 0 else RETCODE_ERR


def _dependency_names(manifest: dict) -> set[str]:
  """Return the package names of the dependency tables *manifest* ships."""
  tables = [manifest]
  tables += manifest.get("target", {}).values()
  names = set()
  for table in tables:
    for kind in ("dependencies", "build-dependencies"):
      for key, spec in table.get(kind, {}).items():
        renamed = spec.get("package") if isinstance(spec, dict) else None
        names.add(renamed or key)
  return names


def _check_standalone(repo_root: Path) -> int:
  """Fail when a crate without the dash- prefix ships a dash- dependency."""
  print("checking standalone: unprefixed crates ship no dash- dependency")
  verdict = RETCODE_PASS
  for path in repo_files(repo_root, "pkgs/**/Cargo.toml"):
    manifest = tomllib.loads(path.read_text(encoding="utf-8"))
    name = manifest.get("package", {}).get("name", "")
    if not name or name.startswith("dash-"):
      continue
    for dep in sorted(_dependency_names(manifest)):
      if dep.startswith("dash-"):
        rel = path.relative_to(repo_root)
        print(f"{rel}: standalone crate {name} depends on {dep}")
        verdict = RETCODE_ERR
  return verdict


def main() -> int:
  args = declare_verbs(
    "Validate the crate graph against yanked releases and banned crates.",
    {
      "check": "report every fault, changing nothing",
      "apply": f"also rewrite TOML this branch changed vs {DEFAULT_BASE}",
      "apply-all": "also rewrite every TOML file in the tree",
    },
  ).parse_args()
  fix = args.verb.startswith("apply")
  repo_root = root_dir()
  sources, scoped = format_sources(repo_root, args.verb, (".toml",))

  return tally((
    _check_format(repo_root, sources, fix=fix, scoped=scoped),
    _check_deny(repo_root),
    _check_standalone(repo_root),
  ))


if __name__ == "__main__":
  try:
    sys.exit(main())
  except Exception as exc:  # noqa: BLE001
    print(exc, file=sys.stderr)
    sys.exit(RETCODE_ERR)
