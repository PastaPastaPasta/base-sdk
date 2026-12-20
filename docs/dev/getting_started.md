# Getting Started

> [!TIP]
> On ARM64 and AMD64 Linux and macOS hosts, we offer [development shells](./devshells.md) that provide environments
> identical to or based on environments used in CI as an alternative to manual setup. The following instructions are
> for manual setup.

## Installing Rust

> [!WARNING]
> Some platforms offer Rust through their package manager. Depending on the maintainer policy, this version may be
> well out of date relative to `stable`. `base-sdk` is only validated against its specified minimum supported Rust
> version (MSRV) and `stable`. A pinned `nightly` supplies `rustfmt` alone, as `rustfmt.toml` sets options `stable`
> skips.
>
> Anything outside that set is untested and may result in unexpected behaviour.

It is recommended to use [`rustup`](https://rustup.rs/) to manage your Rust build environment. This guide assumes
that platform-specific instructions to install `rustup` have been followed and your `$PATH` variable has been
refreshed. Running it should print something like the following.

```console
$ rustup --version
rustup 1.29.0 (28d1352db 2026-03-05)
info: This is the version for the rustup toolchain manager, not the rustc compiler.
info: the currently active `rustc` version is `rustc 1.99.1 (58cf8f9c3 2026-10-13)`
```

By default, `rustup` will read [`rust-toolchain.toml`](../../rust-toolchain.toml) and download the necessary
components at the supported versions without further intervention. Should you want to use a different
version, please consult the vendor documentation for
`RUSTUP_TOOLCHAIN` ([source](https://rust-lang.github.io/rustup/environment-variables.html)).

The formatter comes from a pinned `nightly`, which `cargo fmt` runs when `RUSTFMT` names it.

```sh
rustup toolchain install nightly-2026-02-24 --profile minimal --component rustfmt
export RUSTFMT="$(rustup which --toolchain nightly-2026-02-24 rustfmt)"
```

## Installing Go

The Go bindings of `dash-pkc` and their linter, which `just test` and `just lint` run, need [Go](https://go.dev/dl/)
1.26 or newer and a C compiler for cgo.

On Windows, the bindings link the static library that an `x86_64-pc-windows-gnu` toolchain builds. Select one through
`RUSTUP_TOOLCHAIN`, such as `stable-x86_64-pc-windows-gnu`, and put the MinGW-w64 `gcc` on `PATH`.

<!-- [include:contrib/README.md:setup] -->
