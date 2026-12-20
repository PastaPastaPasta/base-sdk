# Recipes for dash-primitives, run as `just primitives::<recipe>`

import '../cargo.just'

crates := "-p dash-primitives"

# Build crate with cargo
[positional-arguments]
build *args='--features=full':
    cargo build -p dash-primitives "$@"

# Build crate with Bazel
[positional-arguments]
zbuild *args:
    bazel build "$@" //pkgs/primitives/...

# Test crate once per feature, with clippy over feature powerset
test:
    cargo hack {{ crates }} {{ powerset }} clippy --all-targets -- -D warnings
    cargo hack {{ crates }} {{ each }} nextest run --config-file {{ quote(justfile_directory() / ".cargo/nextest.toml") }} --no-tests=warn
    cargo hack {{ crates }} {{ each }} test --doc
    cargo hack {{ crates }} {{ each }} test --benches
