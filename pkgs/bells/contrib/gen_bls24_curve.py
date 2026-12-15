#!/usr/bin/env python3
# coding: latin-1

#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""Derive BLS24-509 from its seed, and the inputs of the generator programs.

`CHOICE` holds what is chosen for the curve, and its comment cites each source.
Every other constant follows by the rule its function cites, from the standard
library alone. `regen.py` writes both outputs to `corpus`.

Usage:

  python3 -I pkgs/bells/contrib/gen_bls24_curve.py curve
  python3 -I pkgs/bells/contrib/gen_bls24_curve.py inputs
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from dataclasses import dataclass
from itertools import islice
from typing import TYPE_CHECKING

if TYPE_CHECKING:
  from collections.abc import Iterator

# Bases of the Miller-Rabin test, the primes below 180.
BASES = [n for n in range(2, 180) if all(n % d for d in range(2, n))]

# The coefficients of an element over `Fp`, those of the lower half first.
Element = tuple[int, ...]

# A point in affine coordinates. `None` is the point at infinity.
Point = tuple[Element, Element] | None

# A member of the output, as its name, its comment and its value.
Member = tuple[str, str, object]

# The widest line of a corpus, comments included.
COLUMNS = 120


class Key(str):
  """A key of a corpus, written below a comment of one line."""

  note: str

  def __new__(cls, key: str, note: str) -> Key:
    out = super().__new__(cls, key)
    out.note = note
    return out


@dataclass(frozen=True)
class Noted:
  """A member of a list of a corpus, written below a comment of one line."""

  note: str
  value: object


class DeriveError(Exception):
  """A step whose result fails the check the step states."""


def require(condition: bool, what: str) -> None:
  """Raise `DeriveError` naming *what* unless *condition* holds."""
  if not condition:
    raise DeriveError(what)


@dataclass(frozen=True)
class Choice:
  """What is chosen for the curve."""

  # The bits of `p`, which name the curve.
  bits: int
  # The seed `x0` of the family, as a sum of powers of two.
  seed: str
  # The security level `k` of hash_to_field, in bits.
  level: int


# Table 4 of ePrint 2011/465 lists the seed, with weight 4. Table 5 of ePrint
# 2024/1223 estimates the level at 193 bits. BLS24_509_PARAMS of
# kamel78/efficient-rust-pairings bc646242 holds the generators of the seed.
CHOICE = Choice(bits=509, seed="-2^51 - 2^28 + 2^11 - 2^0", level=192)

# `b` and the type of the twist by the seed modulo 72, for the rows of table
# 1 of ePrint 2011/465.
TABLE_1 = {7: (1, "D"), 16: (4, "M")}

# Messages that keys sign, each with the note above its bytes in hex.
MESSAGES = [
  ("the empty message of appendix J of RFC 9380", b""),
  ("abc of appendix J of RFC 9380", b"abc"),
  ("the bytes 0 to 31, the width of a digest", bytes(range(32))),
]

# The five messages of the vectors of appendix J of RFC 9380.
HASH_MESSAGES = [
  ("the empty message", b""),
  ("abc", b"abc"),
  ("abcdef0123456789", b"abcdef0123456789"),
  ("q128_ and 128 of q", b"q128_" + b"q" * 128),
  ("a512_ and 512 of a", b"a512_" + b"a" * 512),
]

# Signers as pairs of a derived key and a message, each by its index, and the
# pairs listed against the sum of their signatures where the two differ.
AGGREGATES = [
  ("a shared message", [(0, 1), (1, 1)], None),
  ("distinct messages", [(0, 0), (1, 1), (2, 2)], None),
  ("one signer", [(0, 1)], None),
  ("messages swapped between keys", [(0, 1), (1, 2)], [(0, 2), (1, 1)]),
  ("a key replaced", [(0, 1), (1, 2)], [(0, 1), (2, 2)]),
  (
    "a key replaced under a shared message",
    [(0, 1), (1, 1)],
    [(0, 1), (2, 1)],
  ),
]

# Thresholds and counts of shares. Polynomials of degree 1 and 2 are each
# recovered from exactly enough shares and from more.
THRESHOLDS = [(2, 2), (2, 3), (3, 3), (3, 5)]


def is_probable_prime(n: int) -> bool:
  """Miller-Rabin to each of `BASES`."""
  if n < 2:
    return False
  for q in BASES:
    if n % q == 0:
      return n == q
  d, s = n - 1, 0
  while d % 2 == 0:
    d, s = d // 2, s + 1
  for base in BASES:
    x = pow(base, d, n)
    if x in (1, n - 1):
      continue
    for _ in range(s - 1):
      x = x * x % n
      if x == n - 1:
        break
    else:
      return False
  return True


def prime_factors(n: int) -> list[int]:
  """Return the primes that divide *n*, each proven by trial division.

  Pollard's rho splits what has no factor below 4096.
  """
  found: set[int] = set()
  stack = [n]
  while stack:
    m = stack.pop()
    if m == 1:
      continue
    if is_probable_prime(m):
      require(all(m % d for d in range(2, math.isqrt(m) + 1)), "a prime")
      found.add(m)
      continue
    d = next((q for q in range(2, 1 << 12) if m % q == 0), m)
    c = 0
    while d == m:
      c += 1
      x = y = 2
      d = 1
      while d == 1:
        x = (x * x + c) % m
        y = (y * y + c) % m
        y = (y * y + c) % m
        d = math.gcd(abs(x - y), m)
    stack += [d, m // d]
  return sorted(found)


def sha2(bits: int) -> str:
  """Return the least of SHA-256, SHA-384 and SHA-512 that gives *bits*."""
  return next(f"SHA-{size}" for size in (256, 384, 512) if size >= bits)


def even_hex(n: int) -> str:
  """Return the hex of *n* in whole bytes."""
  return f"{n:0{2 * -(-n.bit_length() // 8)}x}"


class Field:
  """`Fp` for `p = 3 mod 4`, or *base* with a square root of *residue*."""

  def __init__(
    self, p: int, base: Field | None = None, residue: Element = ()
  ) -> None:
    self.p, self.base, self.residue = p, base, residue
    self.degree = 2 * base.degree if base else 1
    self.zero: Element = (0,) * self.degree
    self.one = self.lift(1)

  def lift(self, n: int) -> Element:
    return (n % self.p, *self.zero[1:])

  def add(self, a: Element, b: Element) -> Element:
    return tuple((x + y) % self.p for x, y in zip(a, b, strict=True))

  def sub(self, a: Element, b: Element) -> Element:
    return tuple((x - y) % self.p for x, y in zip(a, b, strict=True))

  def neg(self, a: Element) -> Element:
    return self.sub(self.zero, a)

  def mul(self, a: Element, b: Element) -> Element:
    f, half = self.base, self.degree // 2
    if f is None:
      return (a[0] * b[0] % self.p,)
    (a0, a1), (b0, b1) = (a[:half], a[half:]), (b[:half], b[half:])
    high = f.mul(self.residue, f.mul(a1, b1))
    return f.add(f.mul(a0, b0), high) + f.add(f.mul(a0, b1), f.mul(a1, b0))

  def norm(self, a: Element, f: Field) -> Element:
    """Return `a0^2 - residue a1^2` in the base *f*, for `a = a0 + a1 j`."""
    a0, a1 = a[: f.degree], a[f.degree :]
    return f.sub(f.mul(a0, a0), f.mul(self.residue, f.mul(a1, a1)))

  def inv(self, a: Element) -> Element:
    f, half = self.base, self.degree // 2
    if f is None:
      return (pow(a[0], -1, self.p),)
    n = f.inv(self.norm(a, f))
    return f.mul(a[:half], n) + f.neg(f.mul(a[half:], n))

  def pow(self, a: Element, e: int) -> Element:
    result = self.one
    for bit in bin(e)[2:]:
      result = self.mul(result, result)
      if bit == "1":
        result = self.mul(result, a)
    return result

  def sqrt(self, a: Element) -> Element | None:
    """Return a square root of *a*, or `None` where it has none.

    In an extension, `a` is a square exactly when its norm is one in the base.
    For `a = (x + y j)^2`, one of `(a0 +- sqrt(norm)) / 2` is `x^2`.
    """
    f, half = self.base, self.degree // 2
    if f is None:
      root = pow(a[0], (self.p + 1) // 4, self.p)
      return (root,) if root * root % self.p == a[0] else None
    a0, a1 = a[:half], a[half:]
    if a1 == f.zero:
      root = f.sqrt(a0)
      if root is not None:
        return root + f.zero
      root = f.sqrt(f.mul(a0, f.inv(self.residue)))
      return None if root is None else f.zero + root
    n = f.sqrt(self.norm(a, f))
    if n is None:
      return None
    for x2 in (f.add(a0, n), f.sub(a0, n)):
      x = f.sqrt(f.mul(x2, f.inv(f.lift(2))))
      if x is not None:
        return x + f.mul(a1, f.inv(f.add(x, x)))
    return None

  def is_larger(self, a: Element) -> bool:
    """`sign_GF_p^m` of pairing-friendly-curves-16, section 5.1."""
    top = next((c for c in reversed(a) if c), 0)
    return top > (self.p - 1) // 2


@dataclass(frozen=True)
class Curve:
  """`y^2 = x^3 + b` over *field*."""

  field: Field
  b: Element

  def lift_x(self, x: Element, larger: bool) -> Point:
    """Return the point of abscissa *x* with the ordinate of that sign.

    `None` here says that the curve has no such point.
    """
    f = self.field
    y = f.sqrt(f.add(f.mul(x, f.mul(x, x)), self.b))
    if y is None:
      return None
    return (x, y if f.is_larger(y) == larger else f.neg(y))

  def add(self, p1: Point, p2: Point) -> Point:
    f = self.field
    if p1 is None or p2 is None:
      return p1 or p2
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2:
      if f.add(y1, y2) == f.zero:
        return None
      slope = f.mul(f.mul(f.lift(3), f.mul(x1, x1)), f.inv(f.add(y1, y1)))
    else:
      slope = f.mul(f.sub(y2, y1), f.inv(f.sub(x2, x1)))
    x3 = f.sub(f.mul(slope, slope), f.add(x1, x2))
    return (x3, f.sub(f.mul(slope, f.sub(x1, x3)), y1))

  def mul(self, k: int, point: Point) -> Point:
    result: Point = None
    for bit in bin(k)[2:]:
      result = self.add(result, result)
      if bit == "1":
        result = self.add(result, point)
    return result

  def least_points(self, larger: bool) -> Iterator[tuple[int, Point]]:
    """Yield the points of abscissa 1, 2, 3 and on, where one exists."""
    x = 0
    while True:
      x += 1
      point = self.lift_x(self.field.lift(x), larger)
      if point is not None:
        yield x, point

  def roots(self, order: int, beta: int) -> list[Element]:
    """Return the roots of `x^3 + b`, the abscissas of the points of order 2.

    Such a point is a double of a point whose order is a power of two. Its
    abscissa times the three cube roots of one gives all three roots.
    """
    f, odd = self.field, order
    while odd % 2 == 0:
      odd //= 2
    if odd == order:
      return []
    points = (self.mul(odd, point) for _, point in self.least_points(False))
    half = next(point for point in points if point is not None)
    while half[1] != f.zero:
      half = self.add(half, half)
    turns = (f.lift(1), f.lift(beta), f.lift(beta * beta))
    return sorted(f.mul(half[0], turn) for turn in turns)


def twist_order(x0: int, p: int, r: int) -> int:
  """Return the order of the sextic twist over `Fp4` that `r` divides.

  The curve has the trace `t = x0 + 1` over `Fp`, so `t4 = t2^2 - 2 p^2` over
  `Fp4` for `t2 = t^2 - 2 p`. With `4 p^4 = t4^2 + 3 f^2`, the sextic twists
  have the traces `(+-t4 +- 3 f) / 2`.
  """
  t2 = (x0 + 1) ** 2 - 2 * p
  t4 = t2 * t2 - 2 * p * p
  f = math.isqrt((4 * p**4 - t4 * t4) // 3)
  require(3 * f * f + t4 * t4 == 4 * p**4, "4 p^4 = t4^2 + 3 f^2")
  traces = [(s * t4 + e * 3 * f) // 2 for s in (1, -1) for e in (1, -1)]
  orders = [p**4 + 1 - t for t in traces if (p**4 + 1 - t) % r == 0]
  require(len(orders) == 1, "r divides the order of one sextic twist")
  return orders[0]


def expand_message_xmd(name: str, msg: bytes, dst: bytes, size: int) -> bytes:
  """`expand_message_xmd` of RFC 9380, section 5.3.1."""
  new = getattr(hashlib, name.replace("-", "").lower())
  tag = dst + bytes([len(dst)])
  head = bytes(new().block_size) + msg + size.to_bytes(2, "big") + b"\0"
  b0 = new(head + tag).digest()
  out, block = b"", bytes(len(b0))
  for index in range(1, -(-size // len(b0)) + 1):
    mixed = bytes(x ^ y for x, y in zip(b0, block, strict=True))
    block = new(mixed + bytes([index]) + tag).digest()
    out += block
  return out[:size]


class Derived:
  """A curve, with the constants that follow from its choice."""

  def __init__(self) -> None:
    self.choice = CHOICE
    terms = re.findall(r"([+-]?) ?2\^(\d+)", self.choice.seed)
    x0 = self.x0 = sum(int(sign + "1") << int(e) for sign, e in terms)
    # Equation 1 of ePrint 2011/465.
    require(x0 % 3 == 1, "the seed is 1 mod 3")
    r = self.r = x0**8 - x0**4 + 1
    p = self.p = (x0 - 1) ** 2 * r // 3 + x0
    require(p.bit_length() == CHOICE.bits, "p has the bits of the name")
    require(is_probable_prime(p), "p passes the Miller-Rabin test")
    require(p % 4 == 3, "p is 3 mod 4, so u^2 + 1 is irreducible")
    self.fp_bytes = -(-p.bit_length() // 8)
    require(8 * self.fp_bytes - p.bit_length() >= 3, "three bits of flags")
    self.fr_bytes = -(-r.bit_length() // 8)
    # The hash of expand_message_xmd gives at least `2 k` bits, RFC 9380,
    # section 5.3.1. `H` of KeyGen gives at least `ceil(log2(r))` bits,
    # bls-signature-07, section 2.2.
    self.expand_hash = sha2(2 * self.choice.level)
    self.key_hash = sha2(r.bit_length())
    # `L = ceil((ceil(log2(p)) + k) / 8)` of hash_to_field, RFC 9380, section
    # 5, and `L = ceil((3 * ceil(log2(r))) / 16)` of KeyGen, bls-signature-07,
    # section 2.3.
    self.l = -(-(p.bit_length() + self.choice.level) // 8)
    self.keygen_l = -(-3 * r.bit_length() // 16)
    self.tower()
    self.curves()
    self.endomorphisms()
    self.generators()
    self.scalars()
    self.map()

  def tower(self) -> None:
    """Build `Fp4` and check that `w^6 - v` is irreducible over it.

    By Euler's criterion `1 + u` is a square of nothing in `Fp2`, and `v` is
    neither a square nor a cube in `Fp4`.
    """
    p = self.p
    self.fp = Field(p)
    self.fp2 = Field(p, self.fp, self.fp.lift(-1))
    self.fp4 = Field(p, self.fp2, (1, 1))
    self.v: Element = (0, 0, 1, 0)
    euler = self.fp2.pow((1, 1), (p * p - 1) // 2)
    require(euler == self.fp2.lift(-1), "1 + u is no square in Fp2")
    for degree in (2, 3):
      power = self.fp4.pow(self.v, (p**4 - 1) // degree)
      require(power != self.fp4.one, f"v is no power of degree {degree}")

  def curves(self) -> None:
    """Find `b`, the twist that carries G2, and the cofactors."""
    x0, p, r, fp, fp4 = self.x0, self.p, self.r, self.fp, self.fp4
    # The trace is `x0 + 1`, so the curve has `p - x0` points. `b` is the least
    # positive one whose curve has that order, which four points decide.
    order = p - x0
    self.h1 = (x0 - 1) ** 2 // 3
    require(self.h1 * r == order, "the order of the curve is h r")
    for b in range(1, 100):
      curve = Curve(fp, fp.lift(b))
      points = islice(curve.least_points(False), 4)
      if all(curve.mul(order, q) is None for _, q in points):
        break
    else:
      raise DeriveError("no b below 100 gives the order")
    self.b, self.e1 = b, curve
    # Of `b / v` and `b v`, the twist is the one whose order `r` divides,
    # proposition 4 of ePrint 2011/465.
    order2 = twist_order(x0, p, r)
    self.h2 = order2 // r
    twists = {
      "D": fp4.mul(fp4.lift(b), fp4.inv(self.v)),
      "M": fp4.mul(fp4.lift(b), self.v),
    }
    kinds = []
    for kind, b2 in twists.items():
      curve = Curve(fp4, b2)
      _, point = next(curve.least_points(False))
      if curve.mul(order2, point) is None:
        kinds.append(kind)
    require(len(kinds) == 1, "one of the two twists has the order")
    self.twist = kinds[0]
    self.e2 = Curve(fp4, twists[self.twist])
    require(TABLE_1[x0 % 72] == (b, self.twist), "b and the twist of table 1")
    # The check `psi(Q) = [x0]Q` needs the cofactors coprime, and `[r]Q = O`
    # decides G2 when `r` is prime to its cofactor.
    require(math.gcd(self.h1, self.h2) == 1, "the cofactors are coprime")
    require(math.gcd(self.h1 * self.h2, r) == 1, "r is prime to them")
    # `h_eff = 1 - x0` takes the curve into G1 by the method of section 5 of
    # ePrint 2019/403, which holds when `1 - x0` is a multiple of the exponent
    # of the points of order dividing `h1`. Were it not, the points that
    # `r (1 - x0)` takes to O would form a proper subgroup, closed under
    # negation, which meets at most half of the abscissas of E. So 128 random
    # abscissas whose points it takes to O leave a chance of at most 2^-128.
    self.h_eff = 1 - x0
    found = 0
    for i in range(1 << 16):
      digest = hashlib.sha512(b"BELLS_COFACTOR_" + i.to_bytes(4, "big"))
      x = fp.lift(int.from_bytes(digest.digest(), "big") % p)
      point = self.e1.lift_x(x, False)
      if point is None:
        continue
      cleared = self.e1.mul(self.h_eff % order, point)
      require(self.e1.mul(r, cleared) is None, "1 - x0 clears the cofactor")
      found += 1
      if found == 128:
        break
    require(found == 128, "128 random abscissas lie on E")

  def endomorphisms(self) -> None:
    """Derive `BETA` and the constants of the Frobenius maps."""
    x0, p = self.x0, self.p
    # Equation 1 of ePrint 2011/465 gives `4 p = t^2 + 3 f^2`, so `t / f` is
    # a square root of -3 and `(t / f - 1) / 2` a cube root of one.
    t, f = x0 + 1, (x0 - 1) * (2 * x0**4 - 1) // 3
    require(4 * p == t * t + 3 * f * f, "4 p = t^2 + 3 f^2")
    self.beta = (t * pow(f, -1, p) - 1) * pow(2, -1, p) % p
    require(pow(self.beta, 3, p) == 1 and self.beta != 1, "BETA^3 = 1")
    # `v^(p - 1) = (1 + u)^((p - 1) / 2)` lies in `Fp2`, and
    # `w^(p - 1) = v^((p - 1) / 6)` is `v` times an element of `Fp2`.
    self.frobenius_v = self.fp2.pow((1, 1), (p - 1) // 2)
    w = self.fp4.pow(self.v, (p - 1) // 6)
    require(w[:2] == self.fp2.zero, "w^(p - 1) / v lies in Fp2")
    self.frobenius_w = w[2:]

  def generators(self) -> None:
    """Find the generators by the rule of the least abscissa.

    Each is the cofactor times the point of the least positive integer
    abscissa that the cofactor takes off the point at infinity.
    """
    found = []
    for curve, cofactor in ((self.e1, self.h1), (self.e2, self.h2)):
      x, image = next(
        (x, image)
        for x, point in curve.least_points(True)
        if (image := curve.mul(cofactor, point)) is not None
      )
      require(curve.mul(self.r, image) is None, "a generator has order r")
      found.append((x, image))
    (self.g1_x, self.g1), (self.g2_x, self.g2) = found
    # `(BETA x, y)` is `-x0^4` times `(x, y)` on G1.
    image = self.e1.mul(-(self.x0**4) % self.r, self.g1)
    turned = ((self.beta * self.g1[0][0] % self.p,), self.g1[1])
    require(image == turned, "BETA has the eigenvalue -x0^4 on G1")

  def scalars(self) -> None:
    """Find the least generator of the scalars, which proves `r` prime.

    `r - 1 = x0^4 (x0 - 1) (x0 + 1) (x0^2 + 1)`. By Lucas's test, `r` is prime
    when a number has the order `r - 1` modulo it.
    """
    x0, r = self.x0, self.r
    parts = [abs(x0), abs(x0 - 1), abs(x0 + 1), x0 * x0 + 1]
    require(r - 1 == parts[0] ** 4 * math.prod(parts[1:]), "r - 1 factors")
    self.order_factors = sorted({q for n in parts for q in prime_factors(n)})
    self.scalar_generator = next(
      g
      for g in range(2, 1000)
      if pow(g, r - 1, r) == 1
      and all(pow(g, (r - 1) // q, r) != 1 for q in self.order_factors)
    )

  def map(self) -> None:
    """Find `Z` by appendix H.1 of RFC 9380, and `c1` to `c4` by F.1."""
    p, b = self.p, self.b

    def g(x: int) -> int:
      return (x**3 + b) % p

    def is_square(a: int) -> bool:
      return a == 0 or pow(a, (p - 1) // 2, p) == 1

    for z in (sign * ctr for ctr in range(1, 1000) for sign in (1, -1)):
      if g(z) == 0:
        continue
      h = -3 * z * z * pow(4 * g(z), -1, p) % p
      if h == 0 or not is_square(h):
        continue
      if is_square(g(z)) or is_square(g(-z * pow(2, -1, p))):
        break
    else:
      raise DeriveError("no Z below 1000")
    root = self.fp.sqrt((-g(z) * 3 * z * z % p,))
    require(root is not None, "-g(Z) 3 Z^2 is a square")
    (c3,) = root or (0,)
    self.svdw_z = z
    # `c1` to `c4` of appendix F.1, with the root `c3` of `sgn0` zero.
    self.svdw_c: Element = (
      g(z),
      -z * pow(2, -1, p) % p,
      p - c3 if c3 % 2 else c3,
      -4 * g(z) * pow(3 * z * z, -1, p) % p,
    )

  def dst(self, kind: str) -> str:
    """Section 4.1 of bls-signature-07 over section 8.10 of RFC 9380."""
    suite = f"BLS24{CHOICE.bits}G1_XMD:{self.expand_hash}_SVDW_RO_"
    return f"BLS_{kind}_{suite}POP_"

  def fp_hex(self, a: Element) -> list[str]:
    return [f"{c:0{2 * self.fp_bytes}x}" for c in a]

  def fr_hex(self, k: int) -> str:
    return f"{k:0{2 * self.fr_bytes}x}"

  def scalar(self, index: int) -> int:
    """Return a scalar that depends on *index* alone.

    `hash_to_field` of RFC 9380, section 5.2, into the scalars. The message
    is the four bytes of *index* and the tag is `BELLS_TEST_SCALAR_`.
    """
    size = -(-(self.r.bit_length() + self.choice.level) // 8)
    msg, tag = index.to_bytes(4, "big"), b"BELLS_TEST_SCALAR_"
    uniform = expand_message_xmd(self.expand_hash, msg, tag, size)
    return int.from_bytes(uniform, "big") % self.r

  def curve_members(self) -> list[Member]:
    """Return each constant with its name and a one-line note."""
    c, p, r = self.choice, self.p, self.r
    twist = "b / v" if self.twist == "D" else "b v"
    return [
      ("bits", "The bits of p, which name the curve.", c.bits),
      ("seed", f"The seed x0 = {c.seed}.", self.x0),
      # p and r follow equation 1 of ePrint 2011/465, and b its table 1.
      ("p", "The prime of the base field.", self.fp_hex((p,))[0]),
      ("r", "The prime order of G1 and G2.", self.fr_hex(r)),
      ("b", "b of E, y^2 = x^3 + b.", self.b),
      ("h1", "The cofactor of G1.", even_hex(self.h1)),
      # The type of the twist follows proposition 4 of ePrint 2011/465.
      (
        "twist",
        f"The type of the twist E', y^2 = x^3 + {twist} over Fp4.",
        self.twist,
      ),
      # An element of Fp4 is c0 to c3 of (c0 + c1 u) + (c2 + c3 u) v.
      ("twist_b", "The constant of E'.", self.fp_hex(self.e2.b)),
      ("h2", "The cofactor of G2.", even_hex(self.h2)),
      # The effective cofactor of RFC 9380, section 7, is found by the method
      # of ePrint 2019/403, section 5.
      ("h_eff", "h_eff of hash_to_curve into G1.", self.h_eff),
      (
        "beta",
        "The cube root of one for which (BETA x, y) is -x0^4 (x, y) on G1.",
        self.fp_hex((self.beta,))[0],
      ),
      ("frobenius_v", "v^(p - 1), in Fp2.", self.fp_hex(self.frobenius_v)),
      (
        "frobenius_w",
        "w^(p - 1) / v, in Fp2.",
        self.fp_hex(self.frobenius_w),
      ),
      # The generators are h1 and h2 times the points of least abscissa, each
      # with the ordinate that sign_GF_p^m of pairing-friendly-curves-16 marks.
      (
        "g1",
        f"The generator of G1, of abscissa {self.g1_x} before the cofactor.",
        self.fp_hex(self.g1[0] + self.g1[1]),
      ),
      (
        "g2",
        f"The generator of G2, of abscissa {self.g2_x} before the cofactor.",
        [self.fp_hex(self.g2[0]), self.fp_hex(self.g2[1])],
      ),
      (
        "scalar_generator",
        "The least generator of the multiplicative group of the scalars.",
        self.scalar_generator,
      ),
      # Z follows appendix H.1 of RFC 9380, and c1 to c4 appendix F.1.
      ("svdw_z", "Z of the Shallue-van de Woestijne map.", self.svdw_z),
      ("svdw_c", "c1 to c4 of the map.", self.fp_hex(self.svdw_c)),
      ("fp_bytes", "Bytes of a coordinate.", self.fp_bytes),
      ("fr_bytes", "Bytes of a scalar.", self.fr_bytes),
      ("level", "k of hash_to_field, in bits.", c.level),
      ("expand_hash", "The hash of expand_message_xmd.", self.expand_hash),
      ("l", "L of hash_to_field.", self.l),
      ("key_hash", "H of KeyGen.", self.key_hash),
      ("keygen_l", "L of KeyGen.", self.keygen_l),
      # Section 4.1 of bls-signature-07 forms the tags over the suite of RFC
      # 9380, section 8.10.
      ("sig_dst", "The tag of signatures.", self.dst("SIG")),
      ("pop_dst", "The tag of proofs of possession.", self.dst("POP")),
    ]

  def encode(self, x: Element, larger: bool) -> str:
    """Return the compressed encoding of a point of abscissa *x*.

    Section 5 of pairing-friendly-curves-16, the highest coefficient first.
    """
    out = bytearray.fromhex("".join(reversed(self.fp_hex(x))))
    out[0] |= 0xA0 if larger else 0x80
    return out.hex()

  def decode_rows(self, curve: Curve, generator: Point, name: str) -> dict:
    """Return abscissas to decode by what lies there, each with either sign.

    Small abscissas are keyed by their expression and carry their
    coefficients. Every other abscissa is keyed by its coefficients in hex.
    """
    f = curve.field
    order = self.r * (self.h1 if f.degree == 1 else self.h2)
    cases = [(str(n), f.lift(n)) for n in range(5)]
    if f.degree == 4:
      cases += [(f"{n} (1 + u + v + u v)", (n,) * 4) for n in range(1, 5)]
    roots = curve.roots(order, self.beta)
    ordinals = ("first", "second", "third")
    cases += [
      (Key("".join(self.fp_hex(root)), f"the {ordinal} root of x^3 + b"), root)
      for ordinal, root in zip(ordinals, roots, strict=False)
    ]
    double = curve.add(generator, generator)
    cases += [
      (Key("".join(self.fp_hex(generator[0])), "the generator"), generator[0]),
      (Key("".join(self.fp_hex(double[0])), "its double"), double[0]),
    ]
    rows = {}
    for key, x in cases:
      point = curve.lift_x(x, False)
      small = (n for n in range(2, 13) if curve.mul(n, point) is None)
      if point is None:
        found, verdict = "no point", "not_on_curve"
      elif n := next(small, 0):
        found, verdict = f"a point of order {n}", "not_in_subgroup"
      elif curve.mul(self.r, point) is None:
        found, verdict = f"a point of {name}", "valid"
      else:
        found, verdict = f"a point outside {name}", "not_in_subgroup"
      named = isinstance(key, Key)
      note = f"{key.note}, {found}" if named else found
      given = {} if named else {"x": self.fp_hex(x)}
      rows[Key(str(key), note)] = {
        json.dumps(larger): {
          "in": self.encode(x, larger),
          **given,
          "expect": verdict,
        }
        for larger in (False, True)
      }
    return rows

  def input_members(self) -> list[Member]:
    """Return each table of inputs with its name and a one-line note.

    A scalar that an expression names is keyed by the expression and carries
    its value. Every other scalar is keyed by its value, the only place it is
    written.
    """
    r = self.r
    edges = [
      ("0", 0),
      ("1", 1),
      ("2", 2),
      ("3", 3),
      ("|x0|", abs(self.x0)),
      ("(r - 1) / 2", (r - 1) // 2),
      ("r - 1", r - 1),
    ]
    keys = [self.scalar(i) for i in range(5)]

    def scalar(name: str | None, k: int, field: str) -> tuple[str, dict]:
      """Return the key of *k* and the fields that carry it."""
      if name is not None:
        return name, {field: self.fr_hex(k)}
      return Key(self.fr_hex(k), f"scalar {keys.index(k)}"), {}

    def nest(pairs: list[tuple]) -> dict:
      """Return a table of pairs of scalars, by the first then the second."""
      out: dict = {}
      for name_a, a, name_b, b in pairs:
        key_a, row_a = scalar(name_a, a, "a")
        key_b, row_b = scalar(name_b, b, "b")
        out.setdefault(key_a, {})[key_b] = {**row_a, **row_b}
      return out

    multiplied = [*edges, (None, keys[0]), (None, keys[1])]
    pairs = [
      ("1", 1, "1", 1),
      ("2", 2, "3", 3),
      ("r - 1", r - 1, "1", 1),
      (None, keys[0], None, keys[1]),
      (None, keys[2], None, keys[3]),
    ]
    # The roots of x^3 + b are abscissas of points of order 2. A point decodes
    # exactly when r times it is the point at infinity.
    members: list[Member] = [
      (
        "mul",
        "Scalars that multiply the generators. They are 0 to 3, |x0|,"
        " (r - 1) / 2 and r - 1, then scalars 0 and 1.",
        dict(scalar(name, k, "k") for name, k in multiplied),
      ),
      ("pairing", "Scalars a and b of e([a] g1, [b] g2).", nest(pairs)),
      (
        "decode_g1",
        "Encodings of abscissas of E, with the verdicts the derivation"
        " expects.",
        self.decode_rows(self.e1, self.g1, "G1"),
      ),
      (
        "decode_g2",
        "Encodings of abscissas of E', with the verdicts the derivation"
        " expects.",
        self.decode_rows(self.e2, self.g2, "G2"),
      ),
    ]
    signers = [("1", 1), ("r - 1", r - 1), (None, keys[0]), (None, keys[1])]
    ids = [1, 2, 3, keys[4], 7]

    def listed(pairs: list[tuple[int, int]]) -> list[dict[str, str]]:
      return [
        {"sk": self.fr_hex(keys[k]), "msg": MESSAGES[m][1].hex()}
        for k, m in pairs
      ]

    def signed(name: str | None, sk: int) -> tuple[str, dict]:
      """Return the key of *sk* and its messages, each with the key."""
      key, row = scalar(name, sk, "sk")
      return key, {Key(msg.hex(), note): row for note, msg in MESSAGES}

    thresholds: dict = {}
    for threshold, count in THRESHOLDS:
      thresholds.setdefault(str(threshold), {})[str(count)] = {
        "msg": MESSAGES[1][1].hex(),
        "coefficients": [self.fr_hex(k) for k in keys[:threshold]],
        "ids": [self.fr_hex(i) for i in ids[:count]],
      }

    # The last three aggregates list a pair that signed nothing. Scalar 4 is
    # an id of full width, and the id 7 follows a gap.
    return [
      *members,
      (
        "hash",
        "The messages of appendix J of RFC 9380, under both tags.",
        {
          Key(msg.hex(), note): {
            kind.lower(): {"dst": self.dst(kind)} for kind in ("SIG", "POP")
          }
          for note, msg in HASH_MESSAGES
        },
      ),
      (
        "sign",
        "Secret keys and the messages they sign.",
        dict(signed(name, sk) for name, sk in signers),
      ),
      (
        "aggregate",
        "Signers whose signatures add up, and the pairs listed against them.",
        [
          Noted(
            note,
            {"signers": listed(signing), "listed": listed(other or signing)},
          )
          for note, signing, other in AGGREGATES
        ],
      ),
      (
        "threshold",
        "Coefficients of a polynomial, the constant first, and the ids that"
        " sign abc, by threshold and count.",
        thresholds,
      ),
    ]


def comment(note: str, pad: str) -> str:
  """Return *note* as a comment line at *pad*, within `COLUMNS`."""
  line = f"{pad}// {note}"
  require(len(line) <= COLUMNS, f"the note {note!r} spans lines")
  return line + "\n"


def dump(value: object, pad: str = "") -> str:
  """Return *value* as JSON, with the notes of `Key` and `Noted` above them.

  Without notes, the layout is that of `json.dumps` with an indent of 2.
  """
  inner = pad + "  "
  if isinstance(value, dict) and value:
    items = [
      (comment(k.note, inner) if isinstance(k, Key) else "")
      + f"{inner}{json.dumps(str(k))}: {dump(v, inner)}"
      for k, v in value.items()
    ]
    return "{\n" + ",\n".join(items) + f"\n{pad}}}"
  if isinstance(value, list) and value:
    items = [
      comment(v.note, inner) + f"{inner}{dump(v.value, inner)}"
      if isinstance(v, Noted)
      else f"{inner}{dump(v, inner)}"
      for v in value
    ]
    return "[\n" + ",\n".join(items) + f"\n{pad}]"
  return json.dumps(value)


def noted(out: object, given: object) -> object:
  """Return *out* with the notes that *given* holds above what they share."""
  if isinstance(out, dict) and isinstance(given, dict):
    keys = {str(key): key for key in given}
    return {keys.get(k, k): noted(v, given.get(k)) for k, v in out.items()}
  if isinstance(out, list) and isinstance(given, list):
    return [
      Noted(g.note, v) if isinstance(g, Noted) else v
      for v, g in zip(out, given, strict=True)
    ]
  return out


def annotate(body: bytes | str, members: list[Member]) -> str:
  """Return the JSON *body* with the notes of the inputs its rows answer."""
  inputs = {name: rows for name, _, rows in members}
  corpus = {
    section: noted(rows, inputs["mul" if section[:4] == "mul_" else section])
    for section, rows in json.loads(body).items()
  }
  return dump(corpus) + "\n"


def render(members: list[Member]) -> str:
  """Return JSON5 whose members each follow a note of one line."""
  return dump({Key(key, note): value for key, note, value in members}) + "\n"


def main() -> None:
  parser = argparse.ArgumentParser(
    description=__doc__.splitlines()[0] if __doc__ else None
  )
  parser.add_argument("output", choices=["curve", "inputs"])
  args = parser.parse_args()
  derived = Derived()
  # Both outputs are this crate's own derivation, kept as an exception to the
  # rule that corpora hold third-party values, so that the generator programs
  # and the crate read one curve.
  if args.output == "curve":
    text = render(derived.curve_members())
  else:
    text = render(derived.input_members())
  sys.stdout.buffer.write(text.encode("latin-1"))


if __name__ == "__main__":
  try:
    main()
  except DeriveError as err:
    sys.exit(f"gen_bls24_curve: {err}")
