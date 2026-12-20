# Recipes for dash-num, run as `just num::<recipe>`

import '../cargo.just'

crates := "-p dash-num"

# Build crate with cargo
[positional-arguments]
build *args='--features=full':
    cargo build -p dash-num "$@"

# Build crate with Bazel
[positional-arguments]
zbuild *args:
    bazel build "$@" //pkgs/num/...

# Test crate once per feature, with clippy over feature powerset
test:
    cargo hack {{ crates }} {{ powerset }} clippy --all-targets -- -D warnings
    cargo hack {{ crates }} {{ each }} nextest run --config-file {{ quote(justfile_directory() / ".cargo/nextest.toml") }} --no-tests=warn
    cargo hack {{ crates }} {{ each }} test --doc
    cargo hack {{ crates }} {{ each }} test --benches
