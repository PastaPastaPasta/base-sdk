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

To import `bells` to your project, add the following to the `[dependencies]` section in `Cargo.toml`

```toml
bells = { version = "0.1.0-beta", features = ["p509"] }
```

To use an unpublished revision of this crate, identify the commit hash to pin against and use the following replacing
the value of `rev`.

```toml
bells = { git = "https://github.com/dashpay/base-sdk", rev = "a1b2c3d4e5f67890abcdef1234567890abcdef", features = ["p509"] }
```

To build this crate on a clone of the repository, at the repository root, run the following

```bash
cargo build --package bells --all-features
```

## Features

This crate is `#![no_std]` + `alloc` by default.

| Feature | Default | Description |
| --- | --- | --- |
| `full` | | Enables all features and `std` support. |
| `p509` | | Enables the BLS24-509 curve. |

## Debug Builds

Signing and verification in unoptimized builds are substantially slower in observed runs. Optimize `bells` and
`crypto-bigint` in the root `Cargo.toml` of your workspace.

```toml
[profile.dev.package.bells]
opt-level = 3

[profile.dev.package.crypto-bigint]
opt-level = 3
```

## Construction

A curve is defined by its seed, `b`, twist, generators and ciphersuite. The moduli, the constants of the Frobenius
maps, of the subgroup checks and of the map to the curve are computed from the definition at compile time.

| Property | Value | Notes |
| --- | --- | --- |
| Family | `r = x0^8 - x0^4 + 1` <br> `p = (x0 - 1)^2 r / 3 + x0` | Equation 1 of [CLN][cln], for the seed `x0` |
| Tower | `Fp2 = Fp[u] / (u^2 + 1)` <br> `Fp4 = Fp2[v] / (v^2 - (1 + u))` <br> `Fp12 = Fp4[s] / (s^3 - v)` <br> `Fp24 = Fp12[w] / (w^2 - s)` | Tower `T3` of proposition 2 of [CLN][cln] with its three non-residues negated, as BLS24 is omitted from [draft-irtf-cfrg-pairing-friendly-curves-16][pfc]. The field is `Fp4[w] / (w^6 - v)` of [RELIC `97db921b`][relic] and [kamel78 `bc646242`][kamel] |
| G2 | Sextic twist over `Fp4`, of D-type `y^2 = x^3 + b / v` or M-type `y^2 = x^3 + b v` | Proposition 4 of [CLN][cln] |
| Generators | The point of the least integer abscissa, times the cofactor | The abscissa is the least positive one whose multiple is a point other than the point at infinity |
| Scheme | Proof of possession, signatures in G1 | Section 3.3 of [draft-irtf-cfrg-bls-signature-07][bls] |
| DSTs | Signature `BLS_SIG_` and proof `BLS_POP_`, then `BLS24<bits>G1_XMD:<hash>_SVDW_RO_POP_` | Section 4.1 of [draft-irtf-cfrg-bls-signature-07][bls], section 8.10 of [RFC 9380][h2c] |
| `expand_message` | XMD, `L = ceil((ceil(log2(p)) + k) / 8)` | Sections 5.2 and 5.3.1 of [RFC 9380][h2c], `k` is the security level |
| Map to E | Shallue-van de Woestijne, `Z` first of appendix H.1, constants of appendix F.1 | Section 6.1 of [RFC 9380][h2c] recommends the map for simplicity of implementation. The simplified SWU map takes an isogeny, such as [kamel78][kamel] lists for BLS24-509 |
| `h_eff` | `1 - x0` | `h_eff` of section 7 of [RFC 9380][h2c], by the method of section 5 of [WB19][wb19] |
| KeyGen | Salt of the caller, by default `H("BLS-SIG-KEYGEN-SALT-")`, `L = ceil(3 ceil(log2(r)) / 16)` | Section 2.3 of [draft-irtf-cfrg-bls-signature-07][bls]. `H` gives at least `ceil(log2(r))` bits, by section 2.2 |
| AggregateVerify | The keys of one message are summed, and KeyValidate takes each key and each sum | Section 2.9 of [draft-irtf-cfrg-bls-signature-07][bls] |
| Subgroup checks | G1 `[x0^4]P = (beta x, -y)` <br> G2 `psi(Q) = [x0]Q` | Section 5.4.1 of [draft-irtf-cfrg-pairing-friendly-curves-16][pfc] allows any method that decides `[r]P = O` |
| Pairing | Cube of the optimal ate pairing | Hard part `3 (p^8 - p^4 + 1) / r = (x0 - 1)^2 (x0 + p) (x0^2 + p^2) (x0^4 + p^4 - 1) + 3` of section 5 of [HHT][hht]. Appendix B.1 of [draft-irtf-cfrg-pairing-friendly-curves-16][pfc] records the multiple 3, and bilinearity holds as 3 does not divide `r` |
| Point form | Compressed only, `point_to_octets_G1`, `point_to_octets_G2`, `octets_to_point_G1` and `octets_to_point_G2`. `Fp4` is `(c0 + c1 u) + (c2 + c3 u) v` with `m = 4` | Sections 5.3, 5.4 and 5.6.1 of [draft-irtf-cfrg-pairing-friendly-curves-16][pfc] |
| Identity | Decodes. KeyValidate refuses it as a key of Verify, PopVerify and AggregateVerify, and as the sum of the keys of FastAggregateVerify | Section 5.6.2 of [draft-irtf-cfrg-pairing-friendly-curves-16][pfc], sections 2.5 and 3.3.4 of [draft-irtf-cfrg-bls-signature-07][bls] |
| Zero scalar | `Fr` reads it, `SecretKey` refuses it | Section 5.6.3 of [draft-irtf-cfrg-pairing-friendly-curves-16][pfc], `1 <= SK < r` of section 2.3 of [draft-irtf-cfrg-bls-signature-07][bls] |
| Threshold | `Signature::recover`, `PublicKey::derive_share` | Outside [draft-irtf-cfrg-bls-signature-07][bls]. Refuses fewer than two shares, zero or repeated ids, and inputs or results at infinity |

## BLS24-509

| Property | Value | Notes |
| --- | --- | --- |
| Seed | `x0 = -2^51 - 2^28 + 2^11 - 1` | Table 4 of [CLN][cln]. Table 5 of [AFG][afg] estimates 193 bits |
| E | `y^2 = x^3 + 1` | Table 1 of [CLN][cln], for seeds `7 mod 72` |
| G2 | D-type twist `y^2 = x^3 + 1 / v` | Table 1 of [CLN][cln], `B24_P509_B0` to `B24_P509_B3` of [RELIC `97db921b`][relic] |
| Generators | G1 `[h](3, y)` <br> G2 `[h2](2, y)` | The larger `y` of each, by `sign_GF_p`. `BLS24_509_PARAMS` of [kamel78 `bc646242`][kamel] holds these points |
| Ciphersuite | `BLS24509G1_XMD:SHA-384_SVDW_RO_`, `k = 192`, `L = 88` | _None._ |
| `H` of KeyGen | SHA-512, `L = 77` | _None._ |

<!-- [start:omit] -->

## Documentation

Documentation for the most recent release of `bells` is available at <https://dashpay.github.io/base-sdk/bells> and
changes between versions are recorded in the [changelog](https://dashpay.github.io/base-sdk/bells/changelog).

<!-- [end:omit] -->

## License

`bells` is released under the terms of the MIT license. Copyright &copy; 2026-present, The Dash Core developers. To
read a copy of the license terms, visit <https://opensource.org/license/MIT>.

[afg]: https://eprint.iacr.org/2024/1223
[bls]: https://datatracker.ietf.org/doc/draft-irtf-cfrg-bls-signature/07/
[cln]: https://eprint.iacr.org/2011/465
[h2c]: https://datatracker.ietf.org/doc/rfc9380
[hht]: https://eprint.iacr.org/2020/875
[kamel]: https://github.com/kamel78/efficient-rust-pairings/tree/bc646242
[pfc]: https://datatracker.ietf.org/doc/draft-irtf-cfrg-pairing-friendly-curves/16/
[relic]: https://github.com/relic-toolkit/relic/tree/97db921b
[wb19]: https://eprint.iacr.org/2019/403
