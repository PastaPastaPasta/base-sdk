#!/usr/bin/env python3
# coding: latin-1

#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

from __future__ import annotations

import asyncio
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
  import argparse

from common import (
  ANSI_BOLD,
  ANSI_GREEN,
  ANSI_RED,
  ANSI_RESET,
  RETCODE_ERR,
  RETCODE_PASS,
  RETCODE_SKIP,
  declare_verbs,
  format_table,
)

# Colour each verdict is reported in.
_STATUS_COLORS = {"pass": ANSI_GREEN, "fail": ANSI_RED}

# Verb sequence a script is driven through, for the scripts whose single
# default pass is narrower than what they can check. A script named here
# runs once per entry; one absent runs once, taking the verb it defaults to.
LINT_PASSES: dict[str, tuple[tuple[str, ...], ...]] = {
  # Formatting the QL and analysing with it are separate verbs, so
  # neither on its own is the whole of what this script checks.
  "lint_codeql": (("check",), ("run-all",)),
}


@dataclass
class LintResult:
  name: str
  retcode: int | None = None
  elapsed: float = 0.0
  stdout_lines: list[str] = field(default_factory=list)
  stderr_lines: list[str] = field(default_factory=list)

  @property
  def status(self) -> str:
    if self.retcode is None:
      return "skip"
    return "pass" if self.retcode == RETCODE_PASS else "fail"


async def _read_stream(
  stream: asyncio.StreamReader,
  prefix: str,
  dest: list[str],
  *,
  is_stderr: bool,
) -> None:
  color = ANSI_RED if is_stderr else ANSI_GREEN
  while True:
    raw = await stream.readline()
    if not raw:
      break
    line = raw.decode(errors="replace").rstrip("\n")
    dest.append(line)
    print(f"{color}({prefix}){ANSI_RESET} {line}")


def _parse_args() -> argparse.Namespace:
  parser = declare_verbs(
    "Run maint/lint/lint_*.py concurrently.",
    {"run": "run every linter and summarise the results"},
  )
  parser.add_argument(
    "--exclude",
    action="append",
    default=[],
    metavar="NAME",
    help=("linter to skip by name"),
  )
  return parser.parse_args()


def _results_table(results: list[LintResult]) -> str:
  headers = ("name", "time", "stdout", "stderr", "status")
  rows: list[tuple[str, ...]] = [
    (
      r.name,
      f"{r.elapsed:.2f}s",
      str(len(r.stdout_lines)),
      str(len(r.stderr_lines)),
      r.status,
    )
    for r in results
  ]
  return format_table(headers, rows, _STATUS_COLORS)


async def _run_linter(script: Path, args: tuple[str, ...]) -> LintResult:
  # The verb is part of the name, so a script driven through more than one
  # pass reports each separately rather than collapsing into one verdict.
  name = " ".join((script.stem, *args))
  result = LintResult(name=name)
  start = time.monotonic()

  proc = await asyncio.create_subprocess_exec(
    sys.executable,
    str(script),
    *args,
    stdout=asyncio.subprocess.PIPE,
    stderr=asyncio.subprocess.PIPE,
  )

  stdout = cast("asyncio.StreamReader", proc.stdout)
  stderr = cast("asyncio.StreamReader", proc.stderr)

  await asyncio.gather(
    _read_stream(stdout, name, result.stdout_lines, is_stderr=False),
    _read_stream(stderr, name, result.stderr_lines, is_stderr=True),
  )

  await proc.wait()
  result.retcode = None if proc.returncode == RETCODE_SKIP else proc.returncode
  result.elapsed = time.monotonic() - start
  return result


async def _main() -> int:
  args = _parse_args()
  lint_dir = Path(__file__).resolve().parent / "lint"
  excluded = set(args.exclude)
  scripts = [
    s for s in sorted(lint_dir.glob("lint_*.py")) if s.stem not in excluded
  ]

  if not scripts:
    print("no lint_*.py scripts found", file=sys.stderr)
    return RETCODE_ERR

  runs = [
    (script, args)
    for script in scripts
    for args in LINT_PASSES.get(script.stem, ((),))
  ]

  print(
    f"{ANSI_BOLD}running {len(runs)} pass(es) "
    f"over {len(scripts)} linter(s)...{ANSI_RESET}\n",
  )

  results = await asyncio.gather(
    *[_run_linter(script, args) for script, args in runs],
  )

  print(f"\n{_results_table(results)}\n")

  return (
    RETCODE_ERR if any(r.status == "fail" for r in results) else RETCODE_PASS
  )


if __name__ == "__main__":
  sys.exit(asyncio.run(_main()))
