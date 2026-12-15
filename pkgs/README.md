Every public `just` recipe is listed below. Run them from the repository root. The root `Justfile` holds the workspace
recipes and loads each module, whose recipes run as `just <module>::<recipe>`. `just --list --list-submodules` prints
every public recipe.

> [!WARNING]
> `just` finds the root `Justfile` from any subdirectory, but a recipe without its `<module>::` path runs the root
> recipe of that name. Running `just build` inside a crate builds the whole workspace.

`<crate>` is one of `bells`, `num`, `p2p_core`, `params`, `pkc`, `pow`, `primitives`, `script` and `types`.

## General

| Recipe | Purpose | Args forwarded |
| --- | --- | --- |
| `just <crate>::build *args` | Build the crate with cargo, `--features full` unless `args` are given | `cargo build` |
| `just <crate>::test` | Run clippy over the crate's feature powerset, then its tests, doctests and bench tests once per feature | *None* |
| `just <crate>::zbuild *args` | Build the crate with Bazel | `bazel build` |
| `just bench` | Run every benchmark in the workspace with `--features full` | *None* |
| `just build` | Build the workspace once per feature | *None* |
| `just comb` | Run `lint`, `test`, `bells::fuzz::test` and `pow::fuzz::test` on every commit since `develop` | *None* |
| `just env` | Enter the `devenv` development shell | *None* |
| `just gha::lock` | Pin every action in `actions.lock`, keeping major version refs | *None* |
| `just gha::setup` | Install or upgrade the `gh actions-lock` extension | *None* |
| `just gha::verify` | Check that `actions.lock` covers every action and each pin resolves | *None* |
| `just lint` | Run every linter, the Bazel graph check and the CodeQL suites | *None* |
| `just lock` | Update the Cargo lockfiles of the workspace, the doc samples and the fuzzers, and the Bazel lockfile | *None* |
| `just menv` | Enter the `mntenv` development shell | *None* |
| `just mutants *args` | Run mutation testing over the workspace | `cargo mutants` |
| `just preview` | Render the documentation site, then serve it over localhost | *None* |
| `just test` | Run clippy, then tests, doctests and bench tests over the workspace with default, no and all features, and rustdoc with `--features full`, then the specs of the Go bindings (`pkc::ffi::go::test`) | *None* |
| `just zbuild *args` | Build every target with Bazel | `bazel build` |

## `bells`

| Recipe | Purpose | Args forwarded |
| --- | --- | --- |
| `just bells::fuzz::build ${target}` | Build `${target}` for AFL++ | *None* |
| `just bells::fuzz::reduce ${target}` | Reduce the AFL++ queue of `${target}` into its corpus | *None* |
| `just bells::fuzz::run ${target} *args` | Fuzz `${target}` (`aggregate`, `decode`, `field`, `keygen`, `recover`, `scalar`, `threshold`, `verify`) | `afl-fuzz` |
| `just bells::fuzz::setup` | Install `cargo-afl` and build AFL++ | *None* |
| `just bells::fuzz::test` | Check the fuzz harness of `bells` | *None* |

## `pkc`

| Recipe | Purpose | Args forwarded |
| --- | --- | --- |
| `just pkc::ffi::c::install prefix *args` | Install the libraries and headers in `prefix`, with the pkg-config definition on Unix | `bazel run` |
| `just pkc::ffi::c::zbuild *args` | Build static and shared libraries with Bazel | `bazel build` |
| `just pkc::ffi::c::ztest *args` | Run the C and C++ tests of the bindings with Bazel | `bazel test` |
| `just pkc::ffi::go::build` | Build the static library with `cargo`, then Go bindings against it | *None* |
| `just pkc::ffi::go::lint` | Lint Go bindings against pinned `golangci-lint` | *None* |
| `just pkc::ffi::go::test *args` | Run Go specs against the bindings | `go test` |
| `just pkc::test` | Run `<crate>::test` over `dash-pkc` and `dash-pkc-ffi`, then the specs of the Go bindings | *None* |

## `pow`

| Recipe | Purpose | Args forwarded |
| --- | --- | --- |
| `just pow::ffi::c::install prefix *args` | Install the libraries and headers in `prefix`, with the pkg-config definition on Unix | `bazel run` |
| `just pow::ffi::c::zbuild *args` | Build static and shared libraries with Bazel | `bazel build` |
| `just pow::ffi::c::ztest *args` | Run the C and C++ tests of the bindings with Bazel | `bazel test` |
| `just pow::fuzz::build target` | Build a `target` for AFL++ | *None* |
| `just pow::fuzz::build_portable target` | Build the baseline `portable` build of a `target` for AFL++ | *None* |
| `just pow::fuzz::reduce target` | Reduce both AFL++ queues of `target` into its corpus, keeping what either build needs | *None* |
| `just pow::fuzz::run target *args` | Fuzz a `target` against sphlib | `afl-fuzz` |
| `just pow::fuzz::run_portable target *args` | Fuzz the baseline `portable` build of a `target` against sphlib | `afl-fuzz` |
| `just pow::fuzz::setup` | Fetch sphlib, install `cargo-afl` and build AFL++ | *None* |
| `just pow::fuzz::test` | Check every stage against sphlib, natively and as a baseline `portable` build | *None* |
