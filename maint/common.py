#!/usr/bin/env python3
# coding: latin-1

#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""Shared constants and helpers for lint scripts."""

from __future__ import annotations

import argparse
import os
import platform
import re
import shutil
import subprocess
import sys
from functools import cache
from pathlib import Path
from typing import TYPE_CHECKING, NoReturn

if TYPE_CHECKING:
  from collections.abc import Callable, Iterable, Mapping, Sequence
  from typing import TextIO

# ANSI escape codes for terminal output.
ANSI_BOLD = "\033[1m"
ANSI_DIM = "\033[2m"
ANSI_GREEN = "\033[32m"
ANSI_RED = "\033[31m"
ANSI_RESET = "\033[0m"

# Cargo workspace roots, relative to the repository root.
CARGO_WORKSPACES: tuple[str, ...] = (".", "docs/samples", "fuzz")

# Rust source roots the analysers scan, relative to the repository root.
SOURCE_DIRS: tuple[str, ...] = ("meta", "pkgs", "docs/samples", "fuzz")

# C translation units. The builds pass no standard, so clang's default holds.
C_UNITS: tuple[str, ...] = (".c",)
C_STD = "gnu17"

# C++ translation units, at the standard the Bazel toolchain passes.
CPP_UNITS: tuple[str, ...] = (".cc", ".cpp", ".cxx")
CPP_STD = "c++17"

# C and C++ translation units.
CXX_UNITS: tuple[str, ...] = C_UNITS + CPP_UNITS

# C and C++ headers; a parser reaches them only through a unit.
CXX_HEADERS: tuple[str, ...] = (".h", ".hh", ".hpp", ".hxx")

# Include directories a unit is built with, keyed by the directory holding it.
# Each entry mirrors its directory's build script and changes with it.
CXX_INCLUDES: dict[str, tuple[str, ...]] = {
  "fuzz/pow": ("third_party/sphlib/c",),
  # `dash_ffi_c` builds the tests against the binding's and the shared headers.
  "pkgs/pkc/ffi/c/tests": ("meta/ffi/include", "pkgs/pkc/ffi/c/include"),
  "pkgs/pkc/ffi/cxx/src": (
    "meta/ffi/include",
    "pkgs/pkc/ffi/c/include",
    "pkgs/pkc/ffi/cxx/include",
    "pkgs/pkc/ffi/cxx/src",
  ),
  # The last Bazel build of the tests, absent until it runs. It fetches the
  # test library beside its output tree.
  "pkgs/pkc/ffi/cxx/src/tests": (
    "bazel-out/../../../external/boost.*/include",
  ),
  "pkgs/pow/ffi/c/tests": ("meta/ffi/include", "pkgs/pow/ffi/c/include"),
  # The last build of `regen.py`, absent until it runs.
  "pkgs/bells/contrib/relic": (
    "target/bells-corpus/relic/relic/include",
    "third_party/relic/include",
  ),
  # The last build of `regen.py`, absent until it runs.
  "pkgs/pkc/contrib": (
    "pkgs/pkc/contrib",
    "target/bls-corpus/current/build/dashbls/depends/relic/include",
    "target/bls-corpus/current/build/generated",
    "target/bls-corpus/current/src",
    "target/bls-corpus/current/src/dashbls/depends/relic/include",
    "target/bls-corpus/current/src/dashbls/include",
    "target/bls-corpus/current/src/dashbls/include/dashbls",
  ),
  # Probes built against a Dash Core tree, here the one `regen.py` builds,
  # and for `bls_pairing` blst's C tree at `target/blst`; absent until then.
  "contrib/vectors/bls_pairing": (
    "target/bls-corpus/current/build/dashbls/depends/relic/include",
    "target/bls-corpus/current/src/dashbls/depends/relic/include",
    "target/blst/bindings",
  ),
  "contrib/vectors/bls_wrapper": (
    "target/bls-corpus/current/src",
    "target/bls-corpus/current/src/dashbls/include",
    "target/bls-corpus/current/src/dashbls/depends/relic/include",
    "target/bls-corpus/current/build/dashbls/depends/relic/include",
    "target/bls-corpus/current/src/dashbls/src",
  ),
}

# Directories of code copied from others, which every check leaves as it is.
CXX_VENDORED: tuple[str, ...] = ("meta/ffi/include/dashpay/_private/tl",)

# Standards of units built otherwise, keyed by the directory holding them.
CXX_STDS: dict[str, str] = {
  "pkgs/bells/contrib/relic": "c++20",
  "pkgs/pkc/contrib": "c++20",
  "pkgs/pkc/ffi/cxx/src": "c++20",
}

# Assumed base branch for codebase.
DEFAULT_BASE = "develop"

# Return codes.
RETCODE_ERR = 1
RETCODE_PASS = 0
RETCODE_SKIP = 77

# Matches an address that names something other than a path on disk.
_OFF_DISK_RE = re.compile(r"^(?:[A-Za-z][A-Za-z0-9+.\-]*:|//|#)")


class _VerbParser(argparse.ArgumentParser):
  """Parser spelling a usage fault in the harness' return codes."""

  def exit(self, status: int = 0, message: str | None = None) -> NoReturn:
    if message:
      self._print_message(message, sys.stderr)
    sys.exit(RETCODE_ERR if status else RETCODE_PASS)


def declare_verbs(
  description: str,
  verbs: Mapping[str, str],
) -> argparse.ArgumentParser:
  """Return a parser taking one of *verbs*.

  *verbs* maps each verb to what it does, and insertion order picks the
  default, so the first entry must avoid mutating effects.
  """
  if not verbs:
    raise ValueError("no verbs declared")
  default = next(iter(verbs))
  parser = _VerbParser(
    description=description,
    formatter_class=argparse.RawTextHelpFormatter,
  )
  parser.add_argument(
    "verb",
    choices=tuple(verbs),
    default=default,
    nargs="?",
    help="\n".join(
      f"{name}: {what}" + (" (default)" if name == default else "")
      for name, what in verbs.items()
    ),
  )
  return parser


def tally(verdicts: Iterable[int | None]) -> int:
  """Return the return code *verdicts* amount to, None being a skipped check.

  One fault fails the run, and a run whose every check skipped is a skip.
  """
  ran = [v for v in verdicts if v is not None]
  if not ran:
    return RETCODE_SKIP
  return RETCODE_ERR if any(v != RETCODE_PASS for v in ran) else RETCODE_PASS


def off_disk(target: str) -> bool:
  """Whether *target* addresses something other than a file on disk."""
  return _OFF_DISK_RE.match(target) is not None


@cache
def _entries(where: Path) -> frozenset[str]:
  """Return the names *where* holds, as the filesystem spells them."""
  return frozenset(entry.name for entry in where.iterdir())


def spelt_as_stored(root: Path, target: Path) -> bool:
  """Whether *target* is spelt as the filesystem under *root* holds it.

  A case-insensitive filesystem resolves a misspelt path, so a wrong-case
  link passes `exists()` on macOS and Windows and then serves a 404 from a
  case-sensitive host. Each component is matched against its directory.
  """
  # Normalising first drops the `..` a caller may have left in the path,
  # which names no directory entry and so would fail the walk outright.
  target = target.resolve()
  if not target.is_relative_to(root):
    return True
  probe = root
  for part in target.relative_to(root).parts:
    if part not in _entries(probe):
      return False
    probe = probe / part
  return True


def is_plain_file(root: Path, name: str) -> bool:
  """Whether *name* is a regular file inside *root*, reached without links."""
  path = root / name
  if not path.is_file():
    return False
  try:
    relative = path.relative_to(root)
  except ValueError:
    return False
  probe = root
  for part in relative.parts:
    probe = probe / part
    if probe.is_symlink():
      return False
  return path.resolve().is_relative_to(root.resolve())


def run_captured(
  argv: Sequence[str],
  cwd: Path | str,
  *,
  env: Mapping[str, str] | None = None,
  stdin: str | None = None,
) -> subprocess.CompletedProcess[str]:
  """Run *argv* in *cwd*, feeding it *stdin*, and return what it wrote."""
  return subprocess.run(  # noqa: S603
    argv,
    capture_output=True,
    check=False,
    cwd=str(cwd),
    env=env,
    input=stdin,
    text=True,
  )


def git_run(cwd: Path | str, *args: str) -> subprocess.CompletedProcess[str]:
  """Run a git command in *cwd* and return the result."""
  return subprocess.run(  # noqa: S603
    [require_bin("git"), *args],
    capture_output=True,
    check=False,
    cwd=str(cwd),
    encoding="utf-8",
    errors="replace",
  )


def git_out(cwd: Path | str, *args: str, strip: bool = True) -> str:
  """Run a git command in *cwd*, raise on failure, return its output.

  The output loses its surrounding whitespace while *strip* holds.
  """
  result = git_run(cwd, *args)
  if result.returncode != 0:
    fault = result.stderr.strip() or result.stdout.strip()
    raise RuntimeError(f"git {args[0]}: {fault or result.returncode}")
  return result.stdout.strip() if strip else result.stdout


def submodule_pin(root: Path, path: str) -> str:
  """Return the commit the index of *root* pins the submodule at *path* to."""
  return git_out(root, "rev-parse", f":{path}")


def fetch_submodule(
  root: Path, path: str, pin: str, sparse: Sequence[str]
) -> Path:
  """Fetch *pin* into the submodule at *path*, setting it up when unborn.

  Setup fetches *pin* at depth one without blobs and checks out only *sparse*.
  Each step is safe to repeat, so an interrupted setup completes on a rerun.
  A submodule with a checkout keeps it and gains *pin* when missing.
  """
  sub = root / path
  fetch = ["fetch", "--quiet", "--depth", "1", "--filter=blob:none"]
  # The `.git` test keeps git from answering for the superproject.
  ready = (sub / ".git").exists()
  if ready and git_run(sub, "rev-parse", "--verify", "-q", "HEAD").returncode:
    ready = False
  if ready:
    if git_run(sub, "cat-file", "-e", f"{pin}^{{commit}}").returncode:
      git_out(sub, *fetch, "origin", pin)
    return sub
  key = f"submodule.{path}.url"
  url = git_out(root, "config", "--file", ".gitmodules", key)
  modules = git_out(root, "rev-parse", "--git-path", "modules")
  gitdir = (root / modules / path).resolve()
  gitdir.parent.mkdir(parents=True, exist_ok=True)
  # The git directory is made in place, as moving one fails across devices.
  git_out(root, "init", "--quiet", f"--separate-git-dir={gitdir}", str(sub))
  rel = os.path.relpath(gitdir, sub.resolve())
  write_atomic(sub / ".git", f"gitdir: {rel}\n".encode())
  worktree = os.path.relpath(sub.resolve(), gitdir)
  git_out(sub, "config", "core.worktree", worktree)
  if git_run(sub, "remote", "set-url", "origin", url).returncode:
    git_out(sub, "remote", "add", "origin", url)
  git_out(sub, "sparse-checkout", "set", "--no-cone", *sparse)
  git_out(sub, *fetch, "origin", pin)
  git_out(sub, "checkout", "--quiet", "--force", "--detach", pin)
  git_out(root, "submodule", "--quiet", "init", "--", path)
  return sub


def write_atomic(path: Path, data: bytes, mode: int | None = None) -> None:
  """Write *data* to *path* through a temporary file beside it.

  A failed write leaves the file at *path* as it was. The file lands with
  the permissions *mode* when given.
  """
  tmp = path.with_name(f".{path.name}.tmp")
  try:
    tmp.write_bytes(data)
    if mode is not None:
      tmp.chmod(mode)
    os.replace(tmp, path)
  finally:
    tmp.unlink(missing_ok=True)


# Every formatter had grown this body independently, so the hint, the
# phrasing and the empty-list case were copies free to drift apart.
def formatted(
  script: str,
  noun: str,
  sources: list[Path] | None,
  command: Callable[[list[Path]], list[str]],
  *,
  fix: bool,
  scoped: bool,
  cwd: Path | None = None,
  output: Callable[[str, str], None] | None = None,
  per_file: bool = False,
) -> int:
  """Hold *sources* to a formatter, or rewrite them, and say which happened.

  *command* is handed the paths and returns the argv to run. *output* is
  handed what the tool wrote, as stdout and stderr, by a caller that has to
  post-process it; left out, the tool writes to this process's own streams.

  *per_file* runs *command* once per source, for a tool that takes a single
  file, and names each source it fails on.

  *sources* is None where the tool finds its own files, which is the one
  case a count cannot be reported for.
  """
  if sources is not None and not sources:
    print(f"{script}: no {noun} was touched")
    return RETCODE_PASS

  batches = [[p] for p in sources or []] if per_file else [sources or []]
  failed = False
  for batch in batches:
    result = subprocess.run(  # noqa: S603
      command(batch),
      capture_output=output is not None,
      check=False,
      cwd=None if cwd is None else str(cwd),
      text=True,
    )
    if per_file and result.returncode != 0:
      name = batch[0]
      if cwd is not None and name.is_relative_to(cwd):
        name = name.relative_to(cwd)
      print(f"{name}:", file=sys.stderr)
    if output is not None:
      output(result.stdout, result.stderr)
    failed = failed or result.returncode != 0

  if failed:
    if not fix:
      print(
        f"hint: run 'python3 maint/lint/{script}.py apply-all' to rewrite",
        file=sys.stderr,
      )
    return RETCODE_ERR

  if scoped:
    scope = f"{len(sources or [])} touched {noun}(s)"
  elif sources is None:
    scope = f"every {noun}"
  else:
    scope = f"every {noun} ({len(sources)})"
  print(f"{script}: rewrote {scope}" if fix else f"{script}: {scope} conforms")
  return RETCODE_PASS


def format_verbs(noun: str) -> dict[str, str]:
  """Return the check/apply/apply-all verbs every formatter declares."""
  return {
    "check": f"report every {noun} whose formatting differs",
    "apply": f"rewrite the {noun} this branch changed vs {DEFAULT_BASE}",
    "apply-all": f"rewrite every {noun} in the tree",
  }


def relay(
  text: str,
  repo_root: Path,
  *,
  stream: TextIO | None = None,
  drop: Callable[[str], bool] | None = None,
) -> None:
  """Print *text* with paths shortened against *repo_root*."""
  prefix = str(repo_root) + "/"
  for line in text.splitlines():
    if drop is not None and drop(line):
      continue
    print(line.replace(prefix, ""), file=stream or sys.stdout)


def touched(repo_root: Path, suffixes: tuple[str, ...]) -> list[str]:
  """Return the files matching *suffixes* that this branch has changed."""
  base = git_out(repo_root, "merge-base", DEFAULT_BASE, "HEAD")
  return [
    name
    for name in git_out(repo_root, "diff", "--name-only", base).splitlines()
    if name.endswith(suffixes) and is_plain_file(repo_root, name)
  ]


def repo_files(repo_root: Path, *pathspecs: str) -> list[Path]:
  """Return the tracked files *pathspecs* match, minus submodules.

  Staged files count, so a new file is checked once it is added.
  """
  listed = git_out(repo_root, "ls-files", "-z", "--cached", "--", *pathspecs)
  # A submodule lists as its own directory, which is not a plain file.
  return [
    repo_root / name
    for name in sorted({name for name in listed.split("\0") if name})
    if is_plain_file(repo_root, name)
  ]


def format_sources(
  repo_root: Path,
  verb: str,
  suffixes: tuple[str, ...],
  *pathspecs: str,
) -> tuple[list[Path], bool]:
  """Return the files *verb* covers, and whether the branch scopes them.

  'apply' covers the files ending in *suffixes* that this branch changed.
  Any other verb covers the tracked files matching *pathspecs*, which
  default to *suffixes* at any depth.
  """
  if verb == "apply":
    return [repo_root / name for name in touched(repo_root, suffixes)], True
  specs = pathspecs or tuple(f"*{s}" for s in suffixes)
  return repo_files(repo_root, *specs), False


def format_table(
  headers: tuple[str, ...],
  rows: list[tuple[str, ...]],
  status_colors: dict[str, str] | None = None,
) -> str:
  """Render a markdown table with optional color on the last column."""
  colors = status_colors or {}
  widths = [
    max(len(h), *(len(r[i]) for r in rows), 0) for i, h in enumerate(headers)
  ]

  def fmt(cells: tuple[str, ...], *, color: bool = False) -> str:
    parts: list[str] = []
    for i, cell in enumerate(cells):
      pre = post = ""
      if color and i == len(cells) - 1 and colors:
        pre = colors.get(cell, ANSI_DIM)
        post = ANSI_RESET
      pad = widths[i] - len(cell)
      parts.append(f" {pre}{cell}{post}{' ' * pad} ")
    return f"|{'|'.join(parts)}|"

  sep = "|" + "|".join("-" * (w + 2) for w in widths) + "|"
  return "\n".join(
    [
      fmt(headers),
      sep,
      *(fmt(r, color=True) for r in rows),
    ]
  )


def cxx_flags(repo_root: Path, unit: Path) -> list[str]:
  """Return the flags *unit* is compiled with.

  Raises FileNotFoundError naming an absent include directory, which is
  what an uninitialised submodule or a build not yet run leaves behind.
  """
  relative = unit.relative_to(repo_root)
  std = next(
    (s for holder, s in CXX_STDS.items() if relative.is_relative_to(holder)),
    C_STD if unit.suffix in C_UNITS else CPP_STD,
  )
  # An entry with a wildcard names every directory it matches. The link
  # that opens an entry is followed first, as Bazel's lead out of the tree.
  includes: list[str] = []
  absent: list[str] = []
  for holder, held in CXX_INCLUDES.items():
    if not relative.is_relative_to(holder):
      continue
    for include in held:
      parts = include.split("/")
      fixed = next((i for i, p in enumerate(parts) if "*" in p), len(parts))
      lead = repo_root.joinpath(parts[0]).resolve()
      base = Path(os.path.normpath(lead.joinpath(*parts[1:fixed])))
      rest = "/".join(parts[fixed:])
      held_by = base.glob(rest) if rest else [base]
      found = sorted(str(p) for p in held_by if p.is_dir())
      includes.extend(found)
      if not found:
        absent.append(include)
  if absent:
    raise FileNotFoundError(f"{', '.join(absent)} is absent")
  return [f"-std={std}", *(f"-I{i}" for i in includes)]


def cxx_environ() -> dict[str, str]:
  """Return the environment a C/C++ parser runs in.

  A clang that is not Apple's finds the macOS system headers only through
  'SDKROOT', so it is filled in from xcrun when unset.
  """
  env = dict(os.environ)
  if platform.system() != "Darwin" or env.get("SDKROOT"):
    return env
  try:
    xcrun = require_bin("xcrun")
  except FileNotFoundError:
    return env
  env["SDKROOT"] = subprocess.run(  # noqa: S603
    [xcrun, "--show-sdk-path"],
    capture_output=True,
    check=True,
    text=True,
  ).stdout.strip()
  return env


def find_up_dir(
  start: Path,
  predicate: Callable[[Path], bool],
  label: str = "matching directory",
  stop: Path | None = None,
) -> Path:
  """Walk upward from *start*, returning the first matching directory.

  The walk ends after *stop* when given, so a directory above the tree
  the caller belongs to cannot answer for one inside it.
  """
  for directory in (start, *start.parents):
    if predicate(directory):
      return directory
    if directory == stop:
      break
  raise FileNotFoundError(f"{label} not found above {start}")


def find_up_file(
  start: Path,
  name: str,
  stop: Path | None = None,
) -> Path | None:
  """Walk upward from *start*, returning the first *name* found."""
  try:
    holder = find_up_dir(
      start,
      lambda d: (d / name).is_file(),
      name,
      stop=stop,
    )
  except FileNotFoundError:
    return None
  return holder / name


def is_workspace_root(d: Path) -> bool:
  """Return True if *d* looks like a Cargo workspace root."""
  cargo = d / "Cargo.toml"
  return (
    cargo.is_file()
    and "[workspace]" in cargo.read_text(encoding="utf-8")
    and (d / "pkgs").is_dir()
  )


def require_bin(name: str, path: str | None = None) -> str:
  """Return the path to *name* or raise FileNotFoundError."""
  result = shutil.which(name, path=path)
  if result is None and os.name == "nt":
    result = shutil.which(f"{name}.exe", path=path)
  if result is None:
    where = "in expected path" if path else "in PATH"
    raise FileNotFoundError(f"error: {name} binary not found {where}")
  return result


def optional_bin(name: str, skipped: str = "") -> str | None:
  """Return the path to *name*, or None after reporting *skipped* as skipped."""
  try:
    return require_bin(name)
  except FileNotFoundError as e:
    print(f"{e}, skipping {skipped}".rstrip(), file=sys.stderr)
    return None


@cache
def root_dir() -> Path:
  """Return the workspace root (directory containing Cargo.toml)."""
  return find_up_dir(
    Path(__file__).resolve().parent,
    is_workspace_root,
    "workspace Cargo.toml",
  )


def usable_threads() -> int:
  """Return a conservative thread count (total CPUs minus one)."""
  return max(1, (os.cpu_count() or 2) - 1)


def usable_mem() -> int:
  """Return half the physical RAM in MiB.

  Raises RuntimeError when physical RAM cannot be determined.
  """
  total = _physical_ram_bytes()
  return total // (2 * 1024 * 1024)


def _physical_ram_bytes() -> int:
  """Return total physical RAM in bytes."""
  if sys.platform.startswith("linux"):
    for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
      if line.startswith("MemTotal:"):
        return int(line.split()[1]) * 1024
    raise RuntimeError("MemTotal not found in /proc/meminfo")
  if sys.platform == "darwin":
    try:
      out = subprocess.check_output(
        ["sysctl", "-n", "hw.memsize"],  # noqa: S607
      )
      return int(out.strip())
    except (
      FileNotFoundError, subprocess.CalledProcessError, ValueError,
    ) as exc:
      raise RuntimeError(
        "could not determine physical RAM on macOS",
      ) from exc
  if sys.platform == "win32":
    try:
      out = subprocess.check_output(
        ["powershell", "-NoProfile", "-Command",  # noqa: S607
         "(Get-CimInstance Win32_ComputerSystem)"
         ".TotalPhysicalMemory"],
      ).decode()
      value = out.strip()
      if value.isdigit():
        return int(value)
    except (FileNotFoundError, subprocess.CalledProcessError):
      pass
    try:
      out = subprocess.check_output(
        ["wmic", "computersystem", "get",  # noqa: S607
         "TotalPhysicalMemory", "/value"],
      ).decode()
      for line in out.splitlines():
        if line.startswith("TotalPhysicalMemory="):
          return int(line.split("=", 1)[1].strip())
    except (FileNotFoundError, subprocess.CalledProcessError, ValueError):
      pass
    raise RuntimeError("could not determine physical RAM on Windows")
  raise RuntimeError(f"unsupported platform: {sys.platform}")
