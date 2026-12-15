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

Usage:

  ./pkgs/bells/contrib/gen_sage.py curve.json5 inputs.json5
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from gen_keygen import load
from sage.all__sagemath_schemes import GF, ZZ, EllipticCurve, PolynomialRing

if TYPE_CHECKING:
  from sage.schemes.elliptic_curves.ell_point import (
    EllipticCurvePoint_finite_field as Point,
  )
  from sage.structure.element import Element

# The metadata bits of a compressed point, section 5 of
# draft-irtf-cfrg-pairing-friendly-curves-16.
C_BIT, I_BIT, S_BIT = 0x80, 0x40, 0x20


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
  curve, inputs = (load(Path(arg)) for arg in sys.argv[1:3])
  c = Curve(curve)
  corpus = {
    "mul_g1": multiples(c, inputs["mul"], g2=False),
    "mul_g2": multiples(c, inputs["mul"], g2=True),
  }
  sys.stdout.write(json.dumps(corpus, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
  try:
    main()
  except SageError as err:
    sys.exit(f"gen_sage: {err}")
