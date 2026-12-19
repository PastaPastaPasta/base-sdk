set windows-shell := ["pwsh", "-NoLogo", "-Command"]

python := if os() == "windows" { "python" } else { "python3" }

# `[env]` attribute unavailable on just 1.40 packaged with Debian trixie
# (see https://packages.debian.org/trixie/just)
export RUSTDOCFLAGS := "-D warnings"

# Stops MSYS from rewriting Bazel labels into paths under Git's sh on Windows
export MSYS_NO_PATHCONV := "1"

mod gha ".github/mod.just"
mod bells "pkgs/bells/mod.just"
mod num "pkgs/num/mod.just"
mod p2p_core "pkgs/p2p_core/mod.just"
mod params "pkgs/params/mod.just"
mod pkc "pkgs/pkc/mod.just"
mod pow "pkgs/pow/mod.just"
mod primitives "pkgs/primitives/mod.just"
mod script "pkgs/script/mod.just"
mod types "pkgs/types/mod.just"

import "pkgs/cargo.just"

crates := "--workspace"

[private]
default:
    @just --list

bench:
    cargo bench --workspace --features full

build:
    cargo hack {{ crates }} {{ each }} build

comb:
    {{ python }} contrib/git_filter.py --fast-fail --env NEXTEST_PROFILE=fail-fast develop HEAD -- just lint test bells::fuzz::test pow::fuzz::test

lint:
    {{ python }} maint/lint_all.py --exclude lint_codeql
    {{ python }} maint/lint/lint_bazel.py graph
    {{ python }} maint/lint/lint_codeql.py check
    {{ python }} maint/lint/lint_codeql.py run --lang=rust --with-suite=rust-security-and-quality
    {{ python }} maint/lint/lint_codeql.py run --lang=c --with-suite=cpp-security-and-quality
    {{ python }} maint/lint/lint_codeql.py run --lang=cpp --with-suite=cpp-security-and-quality

lock:
    cargo update --workspace
    cargo update --workspace --manifest-path docs/samples/Cargo.toml
    cargo update --workspace --manifest-path fuzz/Cargo.toml
    git submodule update --init --checkout --depth 1 -- third_party/efficient-rust-pairings
    cargo update --workspace --manifest-path pkgs/bells/contrib/kamel/Cargo.toml
    bazel mod deps --lockfile_mode=update

[positional-arguments]
[unix]
mutants *args:
    cargo mutants "$@"

[extension(".ps1")]
[positional-arguments]
[script("pwsh", "-NoLogo", "-ExecutionPolicy", "Bypass", "-File")]
[windows]
mutants *args:
    $ErrorActionPreference = 'Stop'
    # Takes the arguments from the raw command line, since `-File` splits any
    # argument shaped like a PowerShell parameter at its colon.
    $argv = [Environment]::GetCommandLineArgs()
    $rest = @($argv | Select-Object -Skip ([Array]::IndexOf($argv, '-File') + 2))
    cargo mutants @rest
    exit $LASTEXITCODE

env:
    nix develop ./contrib/nix#devenv

menv:
    nix develop ./contrib/nix#mntenv

preview:
    {{ python }} docs/build_docs.py preview

test:
    cargo clippy {{ crates }} --all-targets -- -D warnings
    cargo clippy {{ crates }} --all-targets --all-features -- -D warnings
    cargo clippy {{ crates }} --all-targets --no-default-features -- -D warnings
    cargo nextest run {{ crates }} --config-file .cargo/nextest.toml --no-tests=warn
    cargo nextest run {{ crates }} --all-features --config-file .cargo/nextest.toml --no-tests=warn
    cargo nextest run {{ crates }} --no-default-features --config-file .cargo/nextest.toml --no-tests=warn
    cargo test {{ crates }} --doc
    cargo test {{ crates }} --doc --all-features
    cargo test {{ crates }} --doc --no-default-features
    cargo doc {{ crates }} --no-deps --features full
    cargo test {{ crates }} --benches
    cargo test {{ crates }} --benches --all-features
    cargo test {{ crates }} --benches --no-default-features
    {{ just_executable() }} --justfile {{ justfile() }} pkc::ffi::go::test

[positional-arguments]
[unix]
zbuild *args:
    bazel build "$@" //...

[extension(".ps1")]
[positional-arguments]
[script("pwsh", "-NoLogo", "-ExecutionPolicy", "Bypass", "-File")]
[windows]
zbuild *args:
    $ErrorActionPreference = 'Stop'
    # Takes the arguments from the raw command line, since `-File` splits any
    # argument shaped like a PowerShell parameter at its colon.
    $argv = [Environment]::GetCommandLineArgs()
    $rest = @($argv | Select-Object -Skip ([Array]::IndexOf($argv, '-File') + 2))
    bazel build @rest //...
    exit $LASTEXITCODE
