[![bells](https://img.shields.io/github/actions/workflow/status/dashpay/base-sdk/pkg_bells.yml?style=flat&logo=github&logoColor=white&label=bells)](https://github.com/dashpay/base-sdk/actions/workflows/pkg_bells.yml)
[![bells](https://img.shields.io/codecov/c/github/dashpay/base-sdk/develop?flag=bells&style=flat&logo=codecov&logoColor=white&label=bells)](https://app.codecov.io/github/dashpay/base-sdk/tree/develop/pkgs%2Fbells)

> [!WARNING]
>
> This library offers low level primitives that are susceptible to misuse. The curves offered are based on available
> reference implementations in the absence of a finalized IETF spec for 192-bit security BLS curves. They may include
> quirks, properties or constructions that may be superseded or deemed insecure by a future standard or review.
>
> **This library has not undergone a formal security review.**

# bells

Signatures over BLS24 pairing-friendly curves.

| | k (Embedding degree) | p (bits) | r (bits) | `p^(k/d)` / G2 (bits) | `p^k` / GT (bits) | Security level |
| --- | --- | --- | --- | --- | --- | --- |
| [BLS24-509](#bls24-509) | 24 | 509 | 409 | 2034 | 12202 | 192 |

## Usage

The feature `p509` enables BLS24-509.

```toml
bells = { version = "0.1.0-beta", features = ["p509"] }
```

## Construction

A curve is defined by its seed, `b`, twist, generators and the hash of KeyGen. The moduli, the constants of
the Frobenius maps and of the subgroup checks are computed from the definition at compile time.

| Property | Value | Notes |
| --- | --- | --- |
| Family | `r = x0^8 - x0^4 + 1` <br> `p = (x0 - 1)^2 r / 3 + x0` | Equation 1 of [CLN][cln], for the seed `x0` |
| Tower | `Fp2 = Fp[u] / (u^2 + 1)` <br> `Fp4 = Fp2[v] / (v^2 - (1 + u))` | The order of tower `T3` of proposition 2 of [CLN][cln], as BLS24 is omitted from [draft-irtf-cfrg-pairing-friendly-curves-16][pfc]. |
| G2 | Sextic twist over `Fp4`, of D-type `y^2 = x^3 + b / v` or M-type `y^2 = x^3 + b v` | Proposition 4 of [CLN][cln] |
| Generators | The point of the least integer abscissa, times the cofactor | The abscissa is the least positive one whose multiple is a point other than the point at infinity |
| KeyGen | Salt of the caller, by default `H("BLS-SIG-KEYGEN-SALT-")`, `L = ceil(3 ceil(log2(r)) / 16)` | Section 2.3 of [draft-irtf-cfrg-bls-signature-07][bls]. `H` gives at least `ceil(log2(r))` bits, by section 2.2 |
| Subgroup checks | G1 `[x0^4]P = (beta x, -y)` <br> G2 `psi(Q) = [x0]Q` | Section 5.4.1 of [draft-irtf-cfrg-pairing-friendly-curves-16][pfc] allows any method that decides `[r]P = O` |
| Point form | Compressed only, `point_to_octets_G1`, `point_to_octets_G2`, `octets_to_point_G1` and `octets_to_point_G2`. `Fp4` is `(c0 + c1 u) + (c2 + c3 u) v` with `m = 4` | Sections 5.3, 5.4 and 5.6.1 of [draft-irtf-cfrg-pairing-friendly-curves-16][pfc] |
| Identity | Decodes | Section 5.6.2 of [draft-irtf-cfrg-pairing-friendly-curves-16][pfc] |
| Zero scalar | `Fr` reads it, `SecretKey` refuses it | Section 5.6.3 of [draft-irtf-cfrg-pairing-friendly-curves-16][pfc], `1 <= SK < r` of section 2.3 of [draft-irtf-cfrg-bls-signature-07][bls] |

## BLS24-509

| Property | Value | Notes |
| --- | --- | --- |
| Seed | `x0 = -2^51 - 2^28 + 2^11 - 1` | Table 4 of [CLN][cln]. Table 5 of [AFG][afg] estimates 193 bits |
| E | `y^2 = x^3 + 1` | Table 1 of [CLN][cln], for seeds `7 mod 72` |
| G2 | D-type twist `y^2 = x^3 + 1 / v` | Table 1 of [CLN][cln], `B24_P509_B0` to `B24_P509_B3` of [RELIC `97db921b`][relic] |
| Generators | G1 `[h](3, y)` <br> G2 `[h2](2, y)` | The larger `y` of each, by `sign_GF_p`. `BLS24_509_PARAMS` of [kamel78 `bc646242`][kamel] holds these points |
| `H` of KeyGen | SHA-512, `L = 77` | |

## License

`bells` is released under the terms of the MIT license. Copyright &copy; 2026-present, The Dash Core developers. To
read a copy of the license terms, visit <https://opensource.org/license/MIT>.

[afg]: https://eprint.iacr.org/2024/1223
[bls]: https://datatracker.ietf.org/doc/draft-irtf-cfrg-bls-signature/07/
[cln]: https://eprint.iacr.org/2011/465
[kamel]: https://github.com/kamel78/efficient-rust-pairings/tree/bc646242
[pfc]: https://datatracker.ietf.org/doc/draft-irtf-cfrg-pairing-friendly-curves/16/
[relic]: https://github.com/relic-toolkit/relic/tree/97db921b
