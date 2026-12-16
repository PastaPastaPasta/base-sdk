# Recipes for dash-pow, run as `just pow::<recipe>`

import '../cargo.just'

crates := "-p dash-pow -p dash-pow-ffi"

mod ffi 'ffi/mod.just'
mod fuzz '../../fuzz/pow/mod.just'

# Build crate with cargo
build *args='--features full':
    cargo build -p dash-pow {{ args }}

# Build crate with Bazel
zbuild *args:
    bazel build {{ args }} //pkgs/pow/...

# Test crate once per feature, with clippy over feature powerset
test:
    cargo hack {{ crates }} {{ powerset }} clippy --all-targets -- -D warnings
    cargo hack {{ crates }} {{ each }} nextest run --config-file {{ quote(justfile_directory() / ".cargo/nextest.toml") }} --no-tests=warn
    cargo hack {{ crates }} {{ each }} test --doc
    cargo hack {{ crates }} {{ each }} test --benches
