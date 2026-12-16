"""The workspace's Rust edition, profiles, target flags and triples."""

# Matches `workspace.package.edition`.
RUST_EDITION = "2021"

# Mirrors `[profile.dev]` and `[profile.release]`, with each of Cargo's
# defaults spelled out. Keyed on the Cargo profile `BUILD_PROFILES` names.
PROFILE_RUSTC_FLAGS = {
    "debug": [
        "-Ccodegen-units=256",
        "-Cdebug-assertions=yes",
        "-Cdebuginfo=2",
        "-Copt-level=0",
        "-Coverflow-checks=yes",
        "-Cpanic=unwind",
        "-Cstrip=none",
    ],
    "release": [
        "-Ccodegen-units=1",
        "-Cdebug-assertions=no",
        "-Cdebuginfo=0",
        "-Clto=fat",
        "-Copt-level=3",
        "-Coverflow-checks=no",
        "-Cpanic=abort",
        "-Cstrip=symbols",
    ],
}

# Mirrors the per-architecture `rustflags` in `.cargo/config.toml`. An
# architecture it leaves out builds with rustc's defaults.
TARGET_RUSTC_FLAGS = {
    "aarch64": ["-Ctarget-feature=+aes"],
    "x86_64": [
        "-Ctarget-cpu=x86-64-v3",
        "-Ctarget-feature=+adx,+aes",
    ],
}

# Each `//bazel` profile, keyed by its name, with the Cargo profile it mirrors
# and whether it builds with `TARGET_RUSTC_FLAGS`. Without them, rustc's
# defaults for the target apply.
BUILD_PROFILES = {
    "debug": ("debug", True),
    "portable_debug": ("debug", False),
    "portable_release": ("release", False),
    "release": ("release", True),
}

# Every triple a build may run on or target, with its `@platforms` CPU and
# system, the `//bazel` C library of a Linux one and rustc's default CPU. The
# environment decides which of them it provides.
#
# Naming the default CPU leaves codegen as it is but shows build scripts a
# `-Ctarget-cpu`, as `blst` needs one to pick a mode.
TRIPLES = {
    "aarch64-apple-darwin": ("aarch64", "macos", None, "apple-m1"),
    "aarch64-unknown-linux-gnu": ("aarch64", "linux", "glibc", "generic"),
    "aarch64-unknown-linux-musl": ("aarch64", "linux", "musl", "generic"),
    "armv7-unknown-linux-gnueabihf": ("armv7", "linux", "glibc", "generic"),
    "powerpc64-unknown-linux-gnu": ("ppc", "linux", "glibc", "ppc64"),
    "riscv64gc-unknown-linux-gnu": ("riscv64", "linux", "glibc", "generic-rv64"),
    "x86_64-apple-darwin": ("x86_64", "macos", None, "penryn"),
    "x86_64-pc-windows-gnu": ("x86_64", "windows", None, "x86-64"),
    "x86_64-unknown-linux-gnu": ("x86_64", "linux", "glibc", "x86-64"),
    "x86_64-unknown-linux-musl": ("x86_64", "linux", "musl", "x86-64"),
}
