#!/usr/bin/env python3
# coding: latin-1

#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""Print the BLS24-509 corpus of SageMath as JSON.

Reads the constants and the inputs that `gen_bls24_curve.py` derives, stops
unless SageMath finds the curve they describe, and computes each section over
the arithmetic of SageMath. `regen.py` writes the output to `corpus`.

Hashing runs the reference code of RFC 9380, and pairing the Miller loop of
snark-2-chains, both from `third_party`.

Usage:

  ./pkgs/bells/contrib/gen_sage.py curve.json5 inputs.json5
"""

from __future__ import annotations

import hashlib
import importlib
import json
import sys
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

import sage.all__sagemath_schemes as sage_all
from gen_keygen import load
from sage.all__sagemath_schemes import GF, ZZ, EllipticCurve, PolynomialRing
from sage.repl.preparse import preparse_file

if TYPE_CHECKING:
  from sage.schemes.elliptic_curves.ell_point import (
    EllipticCurvePoint_finite_field as Point,
  )
  from sage.structure.element import Element

# The metadata bits of a compressed point, section 5 of
# draft-irtf-cfrg-pairing-friendly-curves-16.
C_BIT, I_BIT, S_BIT = 0x80, 0x40, 0x20

# The submodules the program runs code of.
THIRD_PARTY = Path(__file__).resolve().parents[3] / "third_party"

# The reference code of RFC 9380, kept in the Sage language.
POC = THIRD_PARTY / "draft-irtf-cfrg-hash-to-curve" / "poc"

# The pairings of El Housni and Guillevic, kept in Python over SageMath.
SNARK = THIRD_PARTY / "snark-2-chains" / "sage"

# The modules of the reference code that hash_to_curve by SvdW imports.
POC_MODULES = (
  "common",
  "curves",
  "ell2_generic",
  "generic_map",
  "h2c_suite",
  "svdw_generic",
  "z_selection",
)


class SageError(Exception):
  """A value SageMath finds other than the derivation states."""


def given(row: dict, field: str, key: str) -> str:
  """Return the input *field* of *row*, or else *key*, the input in hex."""
  return row.get(field, key)


def require(ok: bool, what: str) -> None:
  """Stop with *what* unless *ok*."""
  if not ok:
    raise SageError(what)


class Curve:
  """The curve and its twist over SageMath, in the tower of the crate.

  Fp4 is Fp[v] / (v^4 - 2 v^2 + 2), as u = v^2 - 1 has u^2 = -1 and
  v^2 = 1 + u. An element of Fp4 is written (c0 + c1 u) + (c2 + c3 u) v.
  """

  def __init__(self, curve: dict) -> None:
    self.p, self.r = int(curve["p"], 16), int(curve["r"], 16)
    require(ZZ(self.p).is_prime(), "p is composite")
    require(ZZ(self.r).is_prime(), "r is composite")
    self.size = curve["fp_bytes"]
    self.fp = GF(self.p)
    z = PolynomialRing(self.fp, "z").gen()
    self.fp4 = self.fp.extension(z**4 - 2 * z**2 + 2, names=("v",))
    self.v = self.fp4.gen()
    self.u = self.v**2 - 1
    require(curve["twist"] == "D", "the twist is not of type D")
    b = self.fp(curve["b"])
    twist_b = self.read_fp4(curve["twist_b"])
    require(twist_b == b / self.v, "the twist is not y^2 = x^3 + b / v")
    self.g1_curve = EllipticCurve(self.fp, [0, b])
    self.g2_curve = EllipticCurve(self.fp4, [0, twist_b])
    self.g1 = self.g1_curve([self.read_fp(c) for c in curve["g1"]])
    self.g2 = self.g2_curve([self.read_fp4(c) for c in curve["g2"]])
    for g in (self.g1, self.g2):
      require(not g.is_zero() and (self.r * g).is_zero(), "g is not of order r")

  def read_fp(self, hex_digits: str) -> Element:
    """Return the element of Fp that *hex_digits* hold."""
    return self.fp(int(hex_digits, 16))

  def read_fp4(self, coefficients: list[str]) -> Element:
    """Return the element of Fp4 of *coefficients*, c0 to c3."""
    c0, c1, c2, c3 = (self.read_fp(c) for c in coefficients)
    return (c0 + c1 * self.u) + (c2 + c3 * self.u) * self.v

  def coefficients(self, a: Element) -> list[Element]:
    """Return c0 to c3 of *a*, from its coefficients d0 to d3 over v."""
    d0, d1, d2, d3 = (*a.polynomial().list(), 0, 0, 0, 0)[:4]
    return [self.fp(x) for x in (d0 + d2, d2, d1 + d3, d3)]

  def fp_hex(self, a: Element) -> str:
    """Return the big-endian bytes of *a* in hex."""
    return f"{int(a):0{2 * self.size}x}"

  def larger(self, a: Element) -> bool:
    """Return sign_GF_p of *a*, whether it exceeds its negation."""
    return int(a) > (self.p - 1) // 2

  def larger_fp4(self, a: Element) -> bool:
    """Return sign_GF_p^m of *a*, by its highest nonzero coefficient."""
    nonzero = [c for c in self.coefficients(a) if c != 0]
    return bool(nonzero) and self.larger(nonzero[-1])

  def compress(self, abscissa: str, larger: bool, length: int) -> str:
    """Return *abscissa* in hex with the metadata bits of a point."""
    out = bytearray.fromhex(abscissa)
    require(len(out) == length, "an abscissa has the wrong length")
    out[0] |= C_BIT | (S_BIT if larger else 0)
    return out.hex()

  def encode_g1(self, point: Point) -> str:
    """Return the compressed encoding of *point* of G1."""
    if point.is_zero():
      return f"{C_BIT | I_BIT:02x}" + "00" * (self.size - 1)
    x, y = point.xy()
    return self.compress(self.fp_hex(x), self.larger(y), self.size)

  def encode_g2(self, point: Point) -> str:
    """Return the compressed encoding of *point* of G2."""
    if point.is_zero():
      return f"{C_BIT | I_BIT:02x}" + "00" * (4 * self.size - 1)
    x, y = point.xy()
    digits = "".join(self.fp_hex(c) for c in reversed(self.coefficients(x)))
    return self.compress(digits, self.larger_fp4(y), 4 * self.size)


class Hasher:
  """hash_to_curve into G1 by the reference code of RFC 9380.

  The reference code is preparsed into Python under *build*, as its own
  `Makefile` does with `sage --preparse`, and picks Z by its own search.
  """

  def __init__(self, c: Curve, curve: dict, build: Path) -> None:
    package = build / "sagelib"
    package.mkdir()
    (package / "__init__.py").write_text("")
    for name in POC_MODULES:
      source = preparse_file((POC / f"{name}.sage").read_text())
      header = "from sage.all__sagemath_schemes import *\n"
      (package / f"{name}.py").write_text(header + source)
    sys.path[:0] = [str(build), str(POC)]
    suite = importlib.import_module("sagelib.h2c_suite")
    self.suite, self.definition = suite.BasicH2CSuite, suite.BasicH2CSuiteDef
    self.svdw = importlib.import_module("sagelib.svdw_generic").GenericSvdW
    self.expander = importlib.import_module("hash_to_field").XMDExpander
    self.c, self.curve, self.suites = c, curve, {}
    m2c = self.suite_of(curve["sig_dst"]).m2c
    require(m2c.Z == c.fp(curve["svdw_z"]), "the reference finds another Z")
    constants = [int(m2c.c1), int(m2c.c2), int(m2c.c3), int(m2c.c4)]
    derived = [int(x, 16) for x in curve["svdw_c"]]
    require(constants == derived, "the reference finds other c1 to c4")

  def suite_of(self, dst: str) -> object:
    """Return the suite of the reference code under the tag *dst*."""
    if dst not in self.suites:
      name = self.curve["expand_hash"].replace("-", "").lower()
      expander = self.expander(dst, getattr(hashlib, name), self.curve["level"])
      definition = self.definition(
        f"BLS24-{self.curve['bits']}",
        self.c.fp,
        0,
        self.curve["b"],
        expander,
        getattr(hashlib, name),
        self.curve["l"],
        self.svdw,
        self.curve["h_eff"],
        self.curve["level"],
        True,
        expander.dst,
      )
      self.suites[dst] = self.suite(dst, definition)
    return self.suites[dst]

  def hash(self, msg: bytes, dst: str) -> Point:
    """Return hash_to_curve of *msg* under the tag *dst*, in G1."""
    point = self.c.g1_curve(self.suite_of(dst).hash(msg))
    require((self.c.r * point).is_zero(), "a hash left G1")
    return point


class Pairer:
  """The optimal ate pairing by the Miller loop of snark-2-chains.

  The loop runs over the D-type twist of the crate into Fp24 = Fp4[w] /
  (w^6 - v). The final exponentiation raises to 3 (p^24 - 1) / r, as the
  crate, RELIC and kamel78 do, so the value is the cube of the reduced one.
  """

  def __init__(self, c: Curve, curve: dict) -> None:
    # snark-2-chains imports `sage.all`, which passagemath splits up.
    sys.modules.setdefault("sage.all", sage_all)
    sys.path.insert(0, str(SNARK))
    self.loop = importlib.import_module("pairing").miller_function_ate_aklgl
    s = PolynomialRing(c.fp4, "s").gen()
    self.fp24 = c.fp4.extension(s**6 - c.v, names=("w",))
    self.c, self.seed = c, ZZ(curve["seed"])
    self.exponent = 3 * ((c.p**24 - 1) // c.r)
    base = self.product([(c.g1, c.g2)])
    require(base != 1 and base**c.r == 1, "the pairing degenerates")

  def product(self, pairs: list[tuple[Point, Point]]) -> Element:
    """Return the product of the pairings of *pairs*."""
    value = self.fp24(1)
    for p1, q2 in pairs:
      if not (p1.is_zero() or q2.is_zero()):
        b = self.c.g2_curve.a6()
        value *= self.loop(q2, p1, b, self.seed, self.fp24, D_twist=True)[0]
    return value**self.exponent


def hashes(c: Curve, hasher: Hasher, rows: dict) -> dict:
  """Return hash_to_curve of each message of *rows* under each tag."""
  return {
    msg: {
      tag: {
        **row,
        "out": c.encode_g1(hasher.hash(bytes.fromhex(msg), row["dst"])),
      }
      for tag, row in tags.items()
    }
    for msg, tags in rows.items()
  }


def split(digits: str, degree: int) -> list[str]:
  """Return the *degree* coefficients of *digits*, c0 first."""
  width = len(digits) // degree
  return [digits[i * width : (i + 1) * width] for i in range(degree)]


def verdicts(c: Curve, rows: dict, g2: bool) -> dict:
  """Return what decoding finds at each abscissa of *rows*.

  An abscissa whose `x^3 + b` has no square root lies on no point, and a
  point lies in the group exactly when `r` times it is the point at infinity.
  """
  curve = c.g2_curve if g2 else c.g1_curve
  out = {}
  for case, signs in rows.items():
    out[case] = {}
    for sign, row in signs.items():
      digits = row.get("x") or split(case, 4 if g2 else 1)
      abscissa = "".join(reversed(digits))
      encoded = c.compress(abscissa, sign == "true", len(digits) * c.size)
      require(encoded == row["in"], "an encoding holds another abscissa")
      x = c.read_fp4(digits) if g2 else c.read_fp(digits[0])
      if not (x**3 + curve.a6()).is_square():
        found = "not_on_curve"
      elif (c.r * curve.lift_x(x)).is_zero():
        found = "valid"
      else:
        found = "not_in_subgroup"
      out[case][sign] = {"in": row["in"], "out": found}
  return out


def pairings(c: Curve, pairer: Pairer, rows: dict) -> dict:
  """Return the pairing of the multiples *a* and *b* of the generators.

  Each value is written as the 24 coefficients over Fp, c0 to c3 of the
  coefficients of w^0 to w^5.
  """
  out: dict = {}
  for first, seconds in rows.items():
    for second, row in seconds.items():
      a = int(given(row, "a", first), 16)
      b = int(given(row, "b", second), 16)
      value = pairer.product([(a * c.g1, b * c.g2)])
      moved = pairer.product([((a * b % c.r) * c.g1, c.g2)])
      require(value == moved, "the pairing is not bilinear")
      over_w = [*value.list(), *[c.fp4(0)] * 6][:6]
      digits = [c.fp_hex(k) for a4 in over_w for k in c.coefficients(a4)]
      out.setdefault(first, {})[second] = {**row, "out": digits}
  return out


def multiples(c: Curve, rows: dict, g2: bool) -> dict:
  """Return each scalar of *rows* times the generator of G1 or of G2."""
  generator, encode = (c.g2, c.encode_g2) if g2 else (c.g1, c.encode_g1)
  out = {}
  for name, row in rows.items():
    point = int(given(row, "k", name), 16) * generator
    require((c.r * point).is_zero(), "a multiple left the group")
    out[name] = {**row, "out": encode(point)}
  return out


def main() -> None:
  """Print the corpus."""
  # Imports from `third_party` would leave bytecode in its checkouts.
  sys.dont_write_bytecode = True
  curve, inputs = (load(Path(arg)) for arg in sys.argv[1:3])
  c = Curve(curve)
  with tempfile.TemporaryDirectory() as build:
    hasher = Hasher(c, curve, Path(build))
    pairer = Pairer(c, curve)
    corpus = {
      "hash": hashes(c, hasher, inputs["hash"]),
      "mul_g1": multiples(c, inputs["mul"], g2=False),
      "mul_g2": multiples(c, inputs["mul"], g2=True),
      "pairing": pairings(c, pairer, inputs["pairing"]),
      "decode_g1": verdicts(c, inputs["decode_g1"], g2=False),
      "decode_g2": verdicts(c, inputs["decode_g2"], g2=True),
    }
  sys.stdout.write(json.dumps(corpus, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
  try:
    main()
  except SageError as err:
    sys.exit(f"gen_sage: {err}")
