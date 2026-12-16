#!/usr/bin/env python3
# coding: latin-1

#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""Check (and apply) clang-format styling, lint with clang-tidy and Doxygen."""

from __future__ import annotations

import re
import sys
import tempfile
from pathlib import Path

from common import (
  CXX_HEADERS,
  CXX_UNITS,
  CXX_VENDORED,
  DEFAULT_BASE,
  RETCODE_ERR,
  RETCODE_PASS,
  cxx_environ,
  cxx_flags,
  declare_verbs,
  format_sources,
  formatted,
  optional_bin,
  relay,
  root_dir,
  run_captured,
  tally,
)

# Base name of this script (equivalent to argv[0]).
SCRIPT = Path(__file__).stem

# Progress and summary lines clang-tidy prints per unit, naming no fault.
_NOISE_RE = re.compile(
  r"^(\[\d+/\d+\] Processing file .*"
  r"|\d+ warnings?( and \d+ errors?)? generated\.)$",
)


# Doxygen faults about members with no documentation at all, which this check
# leaves to the author.
_UNDOCUMENTED_RE = re.compile(
  r": warning: (Member|Compound) .* is not documented\.$",
)

# Prepended to line one so Doxygen checks free functions in every file, with
# each line number kept.
_FILE_DOC = b"/** @file */ "


def _check_format(
  repo_root: Path,
  sources: list[Path],
  *,
  fix: bool,
  scoped: bool,
) -> int | None:
  """Format or check *sources*, or None when clang-format is absent."""
  clang_format = optional_bin("clang-format", "the format check")
  if clang_format is None:
    return None

  style = repo_root / "maint" / ".clang-format"
  return formatted(
    SCRIPT,
    "C/C++ file",
    sources,
    lambda paths: [
      clang_format,
      f"--style=file:{style}",
      *(["-i"] if fix else ["--dry-run", "--Werror"]),
      *[str(p) for p in paths],
    ],
    fix=fix,
    scoped=scoped,
    cwd=repo_root,
    output=lambda out, err: relay(out + err, repo_root, stream=sys.stderr),
  )


def _check_tidy(repo_root: Path, sources: list[Path]) -> int | None:
  """Lint the units among *sources*, or None when none could be linted."""
  clang_tidy = optional_bin("clang-tidy", "the lint")
  if clang_tidy is None:
    return None

  units = [s for s in sources if s.suffix in CXX_UNITS]
  if not units:
    print(f"{SCRIPT}: no C/C++ unit was touched")
    return RETCODE_PASS

  # Units sharing flags share one run.
  groups: dict[tuple[str, ...], list[Path]] = {}
  for unit in units:
    try:
      flags = cxx_flags(repo_root, unit)
    except FileNotFoundError as e:
      name = unit.relative_to(repo_root)
      print(f"{e}, skipping the lint of {name}", file=sys.stderr)
      continue
    groups.setdefault(tuple(flags), []).append(unit)

  config = repo_root / "maint" / ".clang-tidy"
  env = cxx_environ()
  linted = 0
  failed = False
  for flags, members in groups.items():
    result = run_captured(
      [
        clang_tidy,
        "--quiet",
        f"--config-file={config}",
        *[str(m) for m in members],
        "--",
        *flags,
      ],
      repo_root,
      env=env,
    )
    relay(
      result.stdout + result.stderr,
      repo_root,
      stream=sys.stderr,
      drop=lambda line: _NOISE_RE.match(line) is not None,
    )
    linted += len(members)
    failed = failed or result.returncode != 0

  if failed:
    return RETCODE_ERR
  if not linted:
    return None
  print(f"{SCRIPT}: {linted} C/C++ unit(s) clean")
  return RETCODE_PASS


def _check_docs(repo_root: Path, sources: list[Path]) -> int | None:
  """Check parameter and return docs in *sources*, or None without Doxygen."""
  doxygen = optional_bin("doxygen", "the doc check")
  if doxygen is None:
    return None

  sources = [
    s for s in sources if "third_party" not in s.relative_to(repo_root).parts
  ]
  if not sources:
    print(f"{SCRIPT}: no C/C++ file was touched")
    return RETCODE_PASS

  config = (repo_root / "maint" / "Doxyfile").read_text(encoding="latin-1")
  with tempfile.TemporaryDirectory(prefix=f"{SCRIPT}-") as tmp:
    staged = Path(tmp) / "src"
    inputs: list[str] = []
    for source in sources:
      copy = staged / source.relative_to(repo_root)
      copy.parent.mkdir(parents=True, exist_ok=True)
      copy.write_bytes(_FILE_DOC + source.read_bytes())
      inputs.append(f'"{copy.as_posix()}"')
    out = (Path(tmp) / "out").as_posix()
    paths = " ".join(inputs)
    result = run_captured(
      [doxygen, "-"],
      tmp,
      stdin=f'{config}\nINPUT = {paths}\nOUTPUT_DIRECTORY = "{out}"\n',
    )
    report = result.stdout + result.stderr
    report = report.replace(f"{staged.as_posix()}/", "")

  # A fault may run onto indented lines naming each parameter it concerns.
  faults: list[str] = []
  keep = False
  for line in report.splitlines():
    if not line[:1].isspace():
      keep = bool(line) and _UNDOCUMENTED_RE.search(line) is None
    if keep:
      faults.append(line)
  relay("\n".join(faults), repo_root, stream=sys.stderr)

  if result.returncode != 0 or faults:
    return RETCODE_ERR
  print(f"{SCRIPT}: {len(sources)} C/C++ file(s) documented")
  return RETCODE_PASS


def main() -> int:
  args = declare_verbs(
    __doc__ or "",
    {
      "check": "report every fault, changing nothing",
      "apply": f"also rewrite C/C++ this branch changed vs {DEFAULT_BASE}",
      "apply-all": "also rewrite every C/C++ file in the tree",
    },
  ).parse_args()
  fix = args.verb.startswith("apply")
  repo_root = root_dir()
  sources, scoped = format_sources(
    repo_root, args.verb, CXX_UNITS + CXX_HEADERS
  )
  sources = [
    s
    for s in sources
    if not any(s.relative_to(repo_root).is_relative_to(v) for v in CXX_VENDORED)
  ]

  return tally((
    _check_format(repo_root, sources, fix=fix, scoped=scoped),
    _check_tidy(repo_root, sources),
    _check_docs(repo_root, sources),
  ))


if __name__ == "__main__":
  try:
    sys.exit(main())
  except Exception as exc:  # noqa: BLE001
    print(exc, file=sys.stderr)
    sys.exit(RETCODE_ERR)
