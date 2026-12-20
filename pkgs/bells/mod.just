# Recipes for bells, run as `just bells::<recipe>`

import '../cargo.just'

crates := "-p bells"

# `__k24` is the family without a curve, which the features of the curves enable
hidden := "--exclude-features __k24"

mod fuzz '../../fuzz/bells/mod.just'

# Build crate with cargo
[positional-arguments]
build *args='--features=full':
    cargo build -p bells "$@"

# Build crate with Bazel
[positional-arguments]
zbuild *args:
    bazel build "$@" //pkgs/bells/...

# Test crate once per feature, with clippy over feature powerset
test:
    cargo hack {{ crates }} {{ hidden }} {{ powerset }} clippy --all-targets -- -D warnings
    cargo hack {{ crates }} {{ hidden }} {{ each }} nextest run --config-file {{ quote(justfile_directory() / ".cargo/nextest.toml") }} --no-tests=warn
    cargo hack {{ crates }} {{ hidden }} {{ each }} test --doc
    cargo hack {{ crates }} {{ hidden }} {{ each }} test --benches
