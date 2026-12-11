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

A curve is defined by its seed. The moduli are computed from the seed at compile time.

| Property | Value | Notes |
| --- | --- | --- |
| Family | `r = x0^8 - x0^4 + 1` <br> `p = (x0 - 1)^2 r / 3 + x0` | Equation 1 of [CLN][cln], for the seed `x0` |

## BLS24-509

| Property | Value | Notes |
| --- | --- | --- |
| Seed | `x0 = -2^51 - 2^28 + 2^11 - 1` | Table 4 of [CLN][cln]. Table 5 of [AFG][afg] estimates 193 bits |

## License

`bells` is released under the terms of the MIT license. Copyright &copy; 2026-present, The Dash Core developers. To
read a copy of the license terms, visit <https://opensource.org/license/MIT>.

[afg]: https://eprint.iacr.org/2024/1223
[cln]: https://eprint.iacr.org/2011/465
