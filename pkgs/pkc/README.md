[![dash-pkc](https://img.shields.io/github/actions/workflow/status/dashpay/base-sdk/pkg_pkc.yml?style=flat&logo=github&logoColor=white&label=pkc)](https://github.com/dashpay/base-sdk/actions/workflows/pkg_pkc.yml)
[![dash-pkc](https://img.shields.io/codecov/c/github/dashpay/base-sdk/develop?flag=dash-pkc&style=flat&logo=codecov&logoColor=white&label=pkc)](https://app.codecov.io/github/dashpay/base-sdk/tree/develop/pkgs%2Fpkc)

> [!WARNING]
>
> It is heavily advised **against** using this library for new consensus implementations and to use established
> spec-conformant libraries like [supranational/blst](https://github.com/supranational/blst) as this library codifies
> primitives predating the final IETF spec and includes a non-standard (now legacy) scheme.
>
> **This library has not undergone a formal security review.**

# dash-pkc

This crate supplies the primitives for signing, verifying and encrypting used by the Dash Base SDK for consensus-stable
types

| Primitive | Encryption | Signing | Encapsulation |
| --- | --- | --- | --- |
| Curve25519 | Unsupported | ✅ (Ed25519) | Unsupported |
| secp256k1 | ✅ (static-static AES-256-CBC PKCS#7 with SHA256 DH) | ✅ | Unsupported |
| BLS12-381 | ✅ (ephemeral-static AES-256-CBC with raw DH) | ✅ | Unsupported |
| BLS24-509 | ✅ (AES-256-GCM keyed by HKDF-SHA256) | ✅ | Unsupported |
| ML-DSA-65 | Not applicable | ✅ | Not applicable |
| ML-KEM-768 | Unsupported | Not applicable | ✅ |
| SLH-DSA-SHA2-128s | Not applicable | ✅ | Not applicable |

The library additionally offers

* Distinct byte bag and operative types to allow parsing _without_ pulling in crypto dependencies with native
  zeroization and constant-time comparison.
  
* A consensus-compatible wrapper around secp256k1 with support for DER (en/de)coding, recoverable signatures and
  Bitcoin-derived compression semantics.
  
* Hybrid key encapsulation
  
  | Construction | Encryption | Encapsulation |
  | --- | --- | --- |
  | secp256k1 + ML-KEM-768 | AES-256-GCM keyed by HKDF-SHA256 | ELIP-0222 |

## Usage

To import `dash-pkc` to your project, add the following to the `[dependencies]` section in `Cargo.toml`

```toml
dash-pkc = "0.4.0-beta"
```

To use an unpublished revision of this crate, identify the commit hash to pin against and use the following replacing
the value of `rev`.

```toml
dash-pkc = { git = "https://github.com/dashpay/base-sdk", rev = "a1b2c3d4e5f67890abcdef1234567890abcdef" }
```

To build this crate on a clone of the repository, at the repository root, run the following

```bash
cargo build --package dash-pkc --all-features
```

## Features

This crate is `#![no_std]` + `alloc` by default.

| Feature | Default | Description |
| --- | --- | --- |
| `bls` | | Enables support for BLS12-381 operations backed by [`blst`](https://docs.rs/blst). Byte types are available without enabling this feature. |
| `bls24` | | Enables support for BLS24-509 operations. Byte types are available without enabling this feature. |
| `codec` | ✅ | Enables support for encoding and decoding types using [`bitcoin-consensus-encoding`](https://docs.rs/bitcoin-consensus-encoding) |
| `ecdsa` | | Enables secp256k1 operations backed by [`rust-secp256k1`](https://docs.rs/secp256k1). Byte types are available without enabling this feature. |
| `eddsa` | | Enables ed25519 operations backed by [`ed25519-dalek`](https://docs.rs/ed25519-dalek). Byte types are available without enabling this feature. |
| `full` | | Enables all features and `std` support. |
| `hke` | | Enables hybrid key encapsulation. Implies `ecdsa` and `mlkem`. Byte types are available without enabling this feature. |
| `mldsa` | | Enables ML-DSA-65 ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) signatures backed by [`ml-dsa`](https://docs.rs/ml-dsa). Byte types are available without enabling this feature. |
| `mlkem` | | Enables ML-KEM-768 ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) key encapsulation backed by [`ml-kem`](https://docs.rs/ml-kem). Byte types are available without enabling this feature. |
| `portable` | | Disables optimizations that constrain CPU support for the target architecture. |
| `serde` | | Enables support for encoding and decoding types using [`serde`](https://github.com/serde-rs/serde). Types serialized as their wire image also need `codec`. |
| `slhdsa` | | Enables SLH-DSA-SHA2-128s ([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)) signatures backed by [`slh-dsa`](https://docs.rs/slh-dsa). Byte types are available without enabling this feature. |

## Debug Builds

SLH-DSA and BLS24-509 operations in unoptimized builds are substantially slower in observed runs. SLH-DSA is compiled as
part of `dash-pkc` and hashes with `sha2`, and BLS24-509 is compiled as part of `bells` with `crypto-bigint`. Optimize
these in the root `Cargo.toml` of your workspace.

```toml
[profile.dev.package.bells]
opt-level = 3

[profile.dev.package.crypto-bigint]
opt-level = 3

[profile.dev.package.dash-pkc]
opt-level = 3

[profile.dev.package.sha2]
opt-level = 3
```

<!-- [start:omit] -->

## Documentation

Documentation for the most recent release of `dash-pkc` is available at <https://dashpay.github.io/base-sdk/pkc> and
changes between versions are recorded in the [changelog](https://dashpay.github.io/base-sdk/pkc/changelog).

<!-- [end:omit] -->

## License

`dash-pkc` is released under the terms of the MIT license. Copyright &copy; 2026-present, The Dash Core developers.
To read a copy of the license terms, visit <https://opensource.org/license/MIT>.
