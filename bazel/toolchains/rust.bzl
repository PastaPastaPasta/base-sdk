"""Defines the Rust toolchains over the sysroot `repository.bzl` links."""

load("@rules_rust//rust:toolchain.bzl", "rust_stdlib_filegroup", "rust_toolchain")
load("@rules_rust//rust/platform:triple.bzl", "triple")
load(
    "@rules_rust//rust/platform:triple_mappings.bzl",
    "system_to_binary_ext",
    "system_to_dylib_ext",
    "system_to_staticlib_ext",
    "system_to_stdlib_linkflags",
)
load(
    "//bazel/rust:workspace.bzl",
    "BUILD_PROFILES",
    "PROFILE_RUSTC_FLAGS",
    "RUST_EDITION",
    "TARGET_RUSTC_FLAGS",
    "TRIPLES",
)
load(":repository.bzl", "constraints")

def _rustc_flags(name, profile):
    """Returns the flags a profile builds a target with."""
    cargo_profile, workspace_flags = BUILD_PROFILES[profile]
    if workspace_flags:
        target_flags = TARGET_RUSTC_FLAGS.get(name.split("-")[0], [])
    else:
        target_flags = ["-Ctarget-cpu=" + TRIPLES[name][3]]
    return target_flags + PROFILE_RUSTC_FLAGS[cargo_profile]

def env_rust_toolchains(name, channel, date, dlltool, host, linker, std, version):
    """Declares a Rust toolchain per target and profile over one sysroot.

    Args:
      name: Unused, as tooling expects each macro to take one.
      channel: Release channel of the environment's `rustc`.
      date: Commit date of that `rustc`, which a nightly is known by.
      dlltool: Path of the `dlltool` rustc runs for a MinGW target, or None where it finds one itself.
      host: Triple `rustc` runs on.
      linker: Path of the linker driver for `host`, or None where rules_rust names one rustc can run.
      std: Triples whose standard library the sysroot holds.
      version: Version of that `rustc`.
    """
    exec_system = triple(host).system
    for tool in ["cargo", "rustc", "rustdoc"]:
        # A missing tool is a batch file on a Windows host.
        native.filegroup(
            name = tool,
            srcs = native.glob(
                ["bin/" + tool + system_to_binary_ext(exec_system), "bin/" + tool + ".bat"],
                allow_empty = True,
            ),
        )
    native.filegroup(
        name = "rustc_lib",
        srcs = native.glob(
            [
                "bin/*{}".format(system_to_dylib_ext(exec_system)),
                "lib/*{}*".format(system_to_dylib_ext(exec_system)),
                "lib/rustlib/{}/codegen-backends/*".format(host),
                "lib/rustlib/{}/lib/*{}*".format(host, system_to_dylib_ext(exec_system)),
                "lib/rustlib/{}/lib/*.rmeta".format(host),
                "lib/rustlib/{}/bin/**".format(host),
            ],
            allow_empty = True,
        ),
    )

    for name in std:
        target = triple(name)
        rust_stdlib_filegroup(
            name = "std_" + name,
            srcs = native.glob(
                [
                    "lib/rustlib/{}/lib/*.rlib".format(name),
                    "lib/rustlib/{}/lib/*.rmeta".format(name),
                    "lib/rustlib/{}/lib/*{}*".format(name, system_to_dylib_ext(target.system)),
                    "lib/rustlib/{}/lib/*{}".format(name, system_to_staticlib_ext(target.system)),
                    "lib/rustlib/{}/lib/self-contained/**".format(name),
                ],
                allow_empty = True,
            ),
        )

        windows_flags = []
        if dlltool and target.system == "windows":
            # rustc would take a linker it finds by path for a MinGW that also
            # replaces its own startup files.
            windows_flags = ["-Cdlltool=" + dlltool, "-Clinker=" + linker, "-Clink-self-contained=yes"]

        # Toolchain flags reach every crate built for the target.
        for profile in BUILD_PROFILES:
            rust_toolchain(
                name = "rustc_{}_{}".format(name, profile),
                binary_ext = system_to_binary_ext(target.system),
                cargo = ":cargo",
                channel = channel,
                default_edition = RUST_EDITION,
                dylib_ext = system_to_dylib_ext(target.system),
                exec_triple = host,
                extra_exec_rustc_flags = windows_flags,
                extra_rustc_flags = _rustc_flags(name, profile) + windows_flags,
                iso_date = date if channel != "stable" else None,
                rust_doc = ":rustdoc",
                rust_std = ":std_" + name,
                rustc = ":rustc",
                rustc_lib = ":rustc_lib",
                staticlib_ext = system_to_staticlib_ext(target.system),
                stdlib_linkflags = system_to_stdlib_linkflags(target.system, target.abi),
                target_triple = name,
                version = version,
            )

            native.toolchain(
                name = "rust_{}_{}".format(name, profile),
                exec_compatible_with = constraints(host),
                target_compatible_with = constraints(name),
                target_settings = ["@@//bazel:profile_" + profile],
                toolchain = ":rustc_{}_{}".format(name, profile),
                toolchain_type = "@rules_rust//rust:toolchain_type",
            )
