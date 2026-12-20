#!/usr/bin/env python3
# coding: latin-1

#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""Write the BLS24-509 corpora from the derivation and the pinned programs.

Fetches absent submodules at their pins and builds the programs under
`target/bells-corpus`. Nothing is written unless every program succeeds. Each
corpus opens with its program and run time, kept while its JSON is unchanged.

Usage:

  ./pkgs/bells/contrib/regen.py
  ./pkgs/bells/contrib/regen.py --corpus target/bells-corpus/check
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import BinaryIO

from common import fetch_submodule, git_out, submodule_pin, write_atomic
from gen_bls24_curve import Derived, annotate
from gen_keygen import load

HERE = Path(__file__).resolve().parent

# The repository root, which holds the submodules' pins.
ROOT = HERE.parents[2]

# The submodules pinned at the programs and vectors the corpora come from.
SUBMODULES = [
  ROOT / "third_party" / name
  for name in (
    "relic",
    "efficient-rust-pairings",
    "wycheproof",
    "draft-irtf-cfrg-hash-to-curve",
    "snark-2-chains",
  )
]

# Where the corpora are written by default.
CORPUS = HERE.parent / "corpus"

# Where the programs are built by default.
BUILD = ROOT / "target" / "bells-corpus"

# The source of each generator program.
PROGRAMS = {
  "kamel": HERE / "kamel" / "src" / "main.rs",
  "relic": HERE / "relic" / "gen_relic.cpp",
  "sage": HERE / "gen_sage.py",
}


class RegenError(Exception):
  """A step that failed."""


def run(
  cmd: list[str | Path],
  log: BinaryIO | None = None,
) -> bytes:
  """Run *cmd* and return its output, or fail.

  With *log*, the output and errors go to that file instead.
  """
  try:
    proc = subprocess.run(  # noqa: S603
      cmd,
      check=True,
      stdout=log or subprocess.PIPE,
      stderr=subprocess.STDOUT if log else None,
    )
  except subprocess.CalledProcessError as err:
    name = Path(cmd[0]).name
    raise RegenError(f"{name} exited with {err.returncode}") from err
  return proc.stdout or b""


def check_pins() -> None:
  """Fetch the submodules at their staged pins if they are absent.

  A submodule checked out at another commit is left as it is, and stops the
  run, so the corpora always come from the staged pins.
  """
  for submodule in SUBMODULES:
    path = submodule.relative_to(ROOT).as_posix()
    pin = submodule_pin(ROOT, path)
    fetch_submodule(ROOT, path, pin, ["/*"])
    head = git_out(submodule, "rev-parse", "HEAD")
    if head != pin:
      fix = f"git submodule update --init --checkout -- {path}"
      msg = f"{path} is at {head}, not its staged pin {pin}"
      raise RegenError(f"{msg}, stage it or run {fix}")
    print(f"regen: {path} at {pin}", file=sys.stderr)


def build(out: Path, jobs: int) -> dict[str, list[str | Path]]:
  """Build the programs under *out* and return their commands by name.

  The output goes to a log there, named in the error when a build fails.
  """
  relic = out / "relic"
  kamel = out / "kamel"
  manifest = HERE / "kamel" / "Cargo.toml"
  out.mkdir(parents=True, exist_ok=True)
  # SageMath keeps its state under DOT_SAGE, which is ~/.sage when unset.
  os.environ["DOT_SAGE"] = str(out / "sage")
  log = out / "build.log"
  with log.open("wb") as sink:
    for cmd in [
      [
        "cmake",
        "-S",
        HERE / "relic",
        "-B",
        relic,
        f"-DRELIC_SRC={SUBMODULES[0]}",
        "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
      ],
      ["cmake", "--build", relic, "--parallel", str(jobs)],
      [
        "cargo",
        "build",
        "--release",
        "--locked",
        "--manifest-path",
        manifest,
        "--target-dir",
        kamel,
        "--jobs",
        str(jobs),
      ],
    ]:
      try:
        run(cmd, log=sink)
      except RegenError as err:
        raise RegenError(f"the build failed, see {log}") from err
  return {
    "kamel": [kamel / "release" / "bells-corpus-kamel"],
    "relic": [relic / "gen_relic"],
    "sage": [sys.executable, PROGRAMS["sage"]],
  }


def derive(out: Path) -> dict[str, tuple[Path, bytes]]:
  """Derive the constants and the inputs of the curve into *out*.

  Returns each output under its name, with the program that wrote it.
  """
  generator = HERE / "gen_bls24_curve.py"
  out.mkdir(parents=True, exist_ok=True)
  output = {}
  for kind in ("curve", "inputs"):
    name = f"bls24_509_{kind}"
    body = run([sys.executable, "-I", generator, kind])
    (out / f"{name}.json5").write_bytes(body)
    output[name] = (generator, body)
  return output


def check_verdicts(name: str, body: bytes, inputs: Path) -> None:
  """Fail unless *body* decodes each abscissa as the derivation expects."""
  # The kamel program decodes nothing.
  if name == "bls24_509_kamel":
    return
  expected, answered = load(inputs), json.loads(body)
  for section in ("decode_g1", "decode_g2"):
    cases = {case: set(signs) for case, signs in expected[section].items()}
    found = answered.get(section, {})
    if {case: set(signs) for case, signs in found.items()} != cases:
      raise RegenError(f"{name} decodes other abscissas in {section}")
    for case, signs in found.items():
      for sign, got in signs.items():
        want = expected[section][case][sign]["expect"]
        if got["out"] != want:
          verdict = f"{got['out']} at {case}, {sign}"
          raise RegenError(f"{name} finds {verdict}, not {want}")


def write(path: Path, program: Path, body: bytes) -> None:
  """Write *body* to *path* under a header naming *program* and the time.

  A corpus whose body is unchanged is left as it is.
  """
  if path.exists() and path.read_bytes().partition(b"\n")[2] == body:
    return
  now = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
  header = f"// {program.relative_to(ROOT).as_posix()}, {now}\n".encode()
  write_atomic(path, header + body)


def jobs_count(text: str) -> int:
  """Parse a number of parallel jobs, at least one."""
  jobs = int(text)
  if jobs < 1:
    raise argparse.ArgumentTypeError(f"{jobs} is not at least 1")
  return jobs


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
  parser.add_argument(
    "--build",
    type=Path,
    default=BUILD,
    help=f"directory to build in, by default {BUILD.relative_to(ROOT)}",
  )
  parser.add_argument(
    "--jobs",
    type=jobs_count,
    default=os.cpu_count() or 1,
    help="parallel build jobs, by default one per processor",
  )
  return parser.parse_args()


def main() -> None:
  args = parse_args()
  check_pins()
  inputs = Derived().input_members()
  programs = build(args.build.resolve(), args.jobs)
  derived = args.build.resolve() / "derived"
  output = derive(derived)
  read = [derived / f"bls24_509_{kind}.json5" for kind in ("curve", "inputs")]
  for program, source in PROGRAMS.items():
    name = f"bls24_509_{program}"
    body = run([*programs[program], *read])
    check_verdicts(name, body, read[1])
    output[name] = (source, annotate(body, inputs).encode())
  keygen = HERE / "gen_keygen.py"
  constants = derived / "bls24_509_curve.json5"
  output["bls24_509_keygen"] = (
    keygen,
    run([sys.executable, keygen, constants]),
  )
  args.corpus.mkdir(parents=True, exist_ok=True)
  for name, (program, body) in output.items():
    write(args.corpus / f"{name}.json5", program, body)


if __name__ == "__main__":
  try:
    main()
  except (RegenError, RuntimeError, OSError) as err:
    sys.exit(f"regen: {err}")
