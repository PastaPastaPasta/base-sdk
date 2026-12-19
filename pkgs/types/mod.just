# Recipes for dash-types and its marker macro, run as `just types::<recipe>`

import '../cargo.just'

crates := "-p dash-types -p dash-types-marker"

# Build crate with cargo
[positional-arguments]
build *args='--features=full':
    cargo build -p dash-types "$@"

# Build crate with Bazel
[positional-arguments]
zbuild *args:
    bazel build "$@" //pkgs/types/...

# Test crate once per feature, with clippy over feature powerset
test:
    cargo hack {{ crates }} {{ powerset }} clippy --all-targets -- -D warnings
    cargo hack {{ crates }} {{ each }} nextest run --config-file {{ quote(justfile_directory() / ".cargo/nextest.toml") }} --no-tests=warn
    cargo hack {{ crates }} {{ each }} test --doc
    cargo hack {{ crates }} {{ each }} test --benches
