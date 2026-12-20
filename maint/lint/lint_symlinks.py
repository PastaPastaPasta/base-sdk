#!/usr/bin/env python3
# coding: latin-1

#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""Validate symbolic link integrity.

All symbolic links must meet these criteria:
- They must be a soft link (hard-links are filesystem-level, not file-level)
- They must use relative paths (to prevent them from breaking in containers)
- They must not dangle (i.e. point to non-existent resources)
- They must not have a depth >1 (i.e. cannot point to another symlink)
- They must not point to resources outside the repository (to prevent escapes)
- They must not appear inside a publishable crate directory (`pkgs/`), unless
  under a path the crate's `Cargo.toml` excludes from packaging
- A target inside a submodule counts as tracked, and must be checked out
- A link into a submodule must be `export-ignore`, as source archives leave
  submodules out, so the link dangles
"""

from __future__ import annotations

import posixpath
import sys
import tomllib
from pathlib import Path

from common import RETCODE_ERR, RETCODE_PASS, git_out

# Mode the index records for a symlink, and the two it records for a file.
_MODE_LINK = "120000"
_MODE_FILE = ("100644", "100755")

# Mode the index records for a submodule.
_MODE_GITLINK = "160000"


def _tracked(repo_root: Path) -> list[tuple[str, str, str]]:
  """Return `(mode, blob, path)` for every entry the index holds."""
  entries: list[tuple[str, str, str]] = []
  listed = git_out(repo_root, "ls-files", "-s", "-z", strip=False)
  for record in listed.split("\0"):
    if not record:
      continue
    meta, _, path = record.partition("\t")
    mode, blob = meta.split()[:2]
    entries.append((mode, blob, path))
  return entries


def _link_fault(
  repo_root: Path,
  modes: dict[str, str],
  path: str,
  target: str,
) -> str | None:
  """Return why *path* is an unacceptable link, or None when it is fine."""
  if posixpath.isabs(target):
    return "absolute target"
  dest = posixpath.normpath(posixpath.join(posixpath.dirname(path), target))
  if dest == ".." or dest.startswith("../"):
    return "target outside the repository"
  if dest not in modes:
    module = _submodule_of(modes, dest)
    if module is None:
      return "target is not tracked"
    if not (repo_root / dest).exists():
      return f"target is missing on disk, is submodule {module} checked out?"
    if (repo_root / dest).is_symlink():
      return "target is itself a link"
    return None
  if modes[dest] == _MODE_LINK:
    return "target is itself a link"
  if not (repo_root / dest).exists():
    return "target is missing on disk"
  return None


def _submodule_of(modes: dict[str, str], dest: str) -> str | None:
  """Return the submodule holding *dest*, or None when no submodule does."""
  parent = posixpath.dirname(dest)
  while parent:
    if modes.get(parent) == _MODE_GITLINK:
      return parent
    parent = posixpath.dirname(parent)
  return None


def _export_ignored(repo_root: Path, path: str) -> bool:
  """Return whether *path* is left out of source archives."""
  out = git_out(repo_root, "check-attr", "export-ignore", "--", path)
  return out.endswith(": set")


def _packaged(repo_root: Path, path: str) -> bool:
  """Return whether *path*, under `pkgs/`, lies in what its crate packages.

  A path under an entry of the crate's `exclude` list stays out of the
  package, so a link there never reaches a published crate.
  """
  parts = path.split("/")
  if len(parts) < 3:
    return True
  manifest = repo_root / "pkgs" / parts[1] / "Cargo.toml"
  try:
    manifest_text = manifest.read_text(encoding="utf-8")
    package = tomllib.loads(manifest_text).get("package", {})
  except (OSError, tomllib.TOMLDecodeError):
    return True
  excluded = {entry.strip("/") for entry in package.get("exclude", [])}
  return parts[2] not in excluded


def _hard_link_fault(repo_root: Path, path: str) -> str | None:
  """Return if *path* is hard linked, or None when it holds one name."""
  try:
    names = (repo_root / path).lstat().st_nlink
  except OSError:
    return None
  return f"hard linked, {names} names" if names > 1 else None


def main() -> int:
  # Two levels above 'maint/lint'. Git cannot say, as '--show-toplevel'
  # names the working directory under an inherited GIT_DIR, which
  # 'git rebase --exec' sets.
  repo_root = Path(__file__).resolve().parents[2]
  entries = _tracked(repo_root)
  modes = {path: mode for mode, _, path in entries}

  faults: list[str] = []
  for mode, blob, path in sorted(entries, key=lambda entry: entry[2]):
    if mode == _MODE_LINK:
      # The target is read as git wrote it, since it can hold leading or
      # trailing whitespace that a strip would silently repair.
      target = git_out(repo_root, "cat-file", "blob", blob, strip=False)
      fault = _link_fault(repo_root, modes, path, target)
      if fault is not None:
        faults.append(f"{path} -> {target}: {fault}")
      elif path.startswith("pkgs/") and _packaged(repo_root, path):
        faults.append(
          f"{path} -> {target}: symlink inside a publishable crate directory "
          "is prohibited",
        )
      else:
        base = posixpath.dirname(path)
        dest = posixpath.normpath(posixpath.join(base, target))
        module = _submodule_of(modes, dest)
        if module is not None and not _export_ignored(repo_root, path):
          faults.append(
            f"{path} -> {target}: links into submodule {module} dangle in "
            "source archives, mark it export-ignore in .gitattributes",
          )
    elif mode in _MODE_FILE:
      fault = _hard_link_fault(repo_root, path)
      if fault is not None:
        faults.append(f"{path}: {fault}")

  for fault in faults:
    print(fault, file=sys.stderr)
  return RETCODE_ERR if faults else RETCODE_PASS


if __name__ == "__main__":
  try:
    sys.exit(main())
  except Exception as exc:  # noqa: BLE001
    print(exc, file=sys.stderr)
    sys.exit(1)
