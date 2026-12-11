# AFL++ helpers, imported into each crate's `fuzz/<crate>/mod.just`

python := if os() == "windows" { "python" } else { "python3" }
fuzz_dir := source_directory()
ramdisk := if os() == "macos" { "/Volumes/mrd-fuzz" } else { "/mnt/mrd-fuzz" }
ramdisk_gib := env("FUZZ_RAMDISK_GIB", "8")
# `cargo afl` sets `RUSTFLAGS`, so `.cargo/config.toml` no longer applies.
# `rustflags` restates the platform minimum over the `target-cpu=native`
# that `cargo afl` adds.
x86_64_flags := "-C target-cpu=x86-64-v3 -C target-feature=+adx,+aes"
aarch64_flags := "-C target-cpu=generic -C target-feature=+aes"
rustflags := if arch() == "x86_64" { x86_64_flags } else if arch() == "aarch64" { aarch64_flags } else { "" }

# Install cargo-afl and build AFL++
[private]
setup_afl:
    cargo install --locked cargo-afl@0.18.2
    cargo afl config --build

# Reduce the queues of `target` under each of `roots` into its committed corpus
[private]
reduce_from crate target +roots:
    {{ python }} {{ quote(justfile_directory() / "contrib/reduce_corpora.py") }} --corpus {{ quote(fuzz_dir / crate / "corpora" / target) }} \
      {{ prepend("--output ", append("/out/" + target, roots)) }} \
      {{ prepend("--binary ", append("/target/release/" + target, roots)) }}

# Build `target` of the fuzz package `package` for AFL++ in a ramdisk
[private]
build_afl package target flags features root: mount_ramdisk
    RUSTFLAGS="{{ flags }}" CARGO_TARGET_DIR={{ root }}/target \
      cargo afl build --release -p {{ package }} --bin {{ target }} {{ features }}

# Fuzz `target` of the fuzz crate of `crate` with AFL++ in a ramdisk
[private]
run_afl crate package target flags features root *args: (build_afl package target flags features root)
    mkdir -p {{ root }}/out
    AFL_AUTORESUME=1 cargo afl fuzz -i {{ quote(fuzz_dir / crate / "corpora" / target) }} -o {{ root }}/out/{{ target }} \
      -x {{ quote(fuzz_dir / "dicts/byte_patterns.dict") }} {{ args }} \
      -- {{ root }}/target/release/{{ target }}

[private]
ramdisk *args:
    sudo "$(command -v {{ python }})" {{ quote(justfile_directory() / "contrib/manage_ramdisk.py") }} {{ args }}

[private]
mount_ramdisk:
    sudo "$(command -v {{ python }})" {{ quote(justfile_directory() / "contrib/manage_ramdisk.py") }} create --label fuzz --size {{ ramdisk_gib }}G --exist-ok
