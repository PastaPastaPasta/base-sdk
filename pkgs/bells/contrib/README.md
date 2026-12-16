The corpora in `pkgs/bells/corpus` hold values that programs independent of the crate computed, or a published
specification lists. The files `bls24_509_curve.json5` and `bls24_509_inputs.json5` are the exception, as they hold this
crate's own derivation of the curve, which every generator program and the crate read.

| Corpus | Generator | Source |
| --- | --- | --- |
| `bls24_509_curve.json5` | `gen_bls24_curve.py` | The constants of the curve, derived from its seed over the Python standard library |
| `bls24_509_inputs.json5` | `gen_bls24_curve.py` | The inputs of the generator programs, each derived by a stated rule |
| `bls24_509_keygen.json5` | `gen_keygen.py` | KeyGen of draft-irtf-cfrg-bls-signature-07 over the Python standard library |
| `bls24_509_kamel.json5` | `kamel` | kamel78/efficient-rust-pairings |
| `bls24_509_relic.json5` | `relic` | RELIC |
| `bls24_509_sage.json5` | `gen_sage.py` | SageMath, as passagemath publishes it, the reference code of RFC 9380 and snark-2-chains |
| `rfc9380_xmd.json5` | _Not applicable_ | Appendices K.1, K.2 and K.3 of RFC 9380 |

RELIC, kamel78/efficient-rust-pairings, the repository of RFC 9380 and zk-curves/snark-2-chains are submodules of
`third_party`, pinned at the commits the corpora come from.

## Derivation

`gen_bls24_curve.py` holds every choice, with its source. The curve is its seed, its security level and the sign of the
ordinates of its generators. The script computes every other constant by the rule its comment cites, and checks each
on the way. It proves `r` prime by Lucas's test, finds `b` and the twist by the orders of the curves, the generators
by the rule of the least abscissa, and `Z` by the search of appendix H.1 of RFC 9380.

The inputs follow rules as well. The scalars are the edges `0` to `3`, `|x0|`, `(r - 1) / 2` and `r - 1`, and the
outputs of `hash_to_field` of RFC 9380 into the scalars under the tag `BELLS_TEST_SCALAR_`. The messages are those of
appendix J of RFC 9380 and the bytes `0` to `31`. The abscissas to decode are `0` to `4`, the roots of `x^3 + b`, and
those of the generators and their doubles. The tables of keys, aggregates, thresholds and pairings name those values.

A corpus keys each row by its input. Bytes are keyed by their hex. A number is keyed by its big-endian hex, or by an
expression that names it, such as `r - 1`, and its row then carries the hex. Rows of two inputs nest one key in the
next, and an abscissa to decode nests whether its ordinate is the larger. Signatures to aggregate have several inputs
each, so their rows form a list. A comment above a key or an element describes it.

The generator programs hold no value of their own. Each reads the two files of the derivation, stops unless the
parameters its library holds are those of the derivation, computes, and writes its outputs beside the inputs. A test of
the crate compares every constant, written or computed at compile time, with the derivation.

| Constant | RELIC | kamel78 |
| --- | --- | --- |
| Seed | Equal | Equal |
| `p`, `r` | Equal | Equal |
| `b` | Equal | Equal |
| Cofactor of G1 | Equal | _Hidden_ |
| `h_eff` | _Hidden_ | Equal |
| Type of the twist | Equal | Equal |
| Constant of the twist | Equal | Equal |
| Cofactor of G2 | Equal | _Hidden_ |
| `BETA` | The square of `BETA` | _Hidden_ |
| Generator of G1 | Equal | Equal |
| Generator of G2 | Read from the derivation | Equal |

RELIC sets the multiple of the point of abscissa `2 + v` as its generator of G2, so its program reads the generator of
the derivation and checks that it lies in G2. No library shows the constants of the Frobenius maps, which the
pairings of the corpora pin. The reference code of RFC 9380 finds the constants of the map to the curve by its own
search, which `gen_sage.py` compares with the derivation.

## Generator programs

The RELIC program checks its signatures, proofs, aggregates, recovered shares and pairings under RELIC's own pairing
before it prints. It labels each abscissa to decode by RELIC's subgroup check, and stops unless `[r]P` agrees and its
own encoding of the abscissa is that of the derivation. `[r]P` is computed with RELIC's affine formulas, as its
projective ones fail at the points of order 2 and 6. It compresses RELIC's points itself, as section 5 of
draft-irtf-cfrg-pairing-friendly-curves-16 specifies, since RELIC writes points in another format.

`gen_sage.py` builds the curve and its twist over the tower of the crate from the derivation, and stops unless both
generators have order `r` and the constant of the twist is `b / v`. It hashes by the reference code of RFC 9380, which
it preparses as the `Makefile` of that code does, and stops unless that code finds the `Z` and the constants of the map
of the derivation. It pairs by the Miller loop of snark-2-chains over the twist of the crate, then raises the value to
`3 (p^24 - 1) / r`, as the crate, RELIC and kamel78 do. An abscissa to decode has to encode as the derivation writes it.

The kamel78 program decodes nothing. The subgroup check of G1 of the library takes the points of order 2 for points of
G1, and its square root loops at zero.

`gen_keygen.py` checks its HKDF against the vectors of `third_party/wycheproof` for `H` before it prints.

## Regenerating

`regen.py` requires the following dependencies, they are provided in the `full` development shell but must be obtained
manually if attempting to run the script outside said environment

* Python 3.11.4 or later
* Git
* CMake
* C99 and C++20 compilers
* nlohmann/json
* A Rust toolchain for an x86-64 host, which kamel78/efficient-rust-pairings requires
* The `corpora` extra of `pyproject.toml`, which holds passagemath for `gen_sage.py`

It fetches the `third_party/relic`, `third_party/efficient-rust-pairings`, `third_party/wycheproof`,
`third_party/draft-irtf-cfrg-hash-to-curve` and `third_party/snark-2-chains` submodules at their pins when they are
absent. Under `target/bells-corpus`, CMake builds RELIC and its program, and Cargo the kamel78 program, with its own
lockfile, which `just lock` refreshes. `gen_bls24_curve.py` then derives the curve, and the generator programs read the
derivation. Nothing is written unless every program succeeds.

Each corpus opens with a line naming the program that computed it and the UTC time it ran. A corpus whose content is
unchanged keeps that line. The comments above the rows of a generator program are those of its inputs.

```bash
pkgs/bells/contrib/regen.py
```
