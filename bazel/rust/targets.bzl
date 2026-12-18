"""Targets for the crates of the workspace."""

load("@bazel_skylib//rules:run_binary.bzl", "run_binary")
load("@bazel_skylib//rules:write_file.bzl", "write_file")
load("@crates//:defs.bzl", "all_crate_deps")
load("@rules_rust//rust:defs.bzl", "rust_library", "rust_proc_macro", "rust_shared_library", "rust_static_library")
load("//bazel/library:compat.bzl", "LINKED")
load("//bazel/library:library.bzl", "library")
load("//bazel/library:metadata.bzl", "abi", "manifest_of", "release", "resource_script", "shared_names")

# rules_rust ignores `[lints]`, so the workspace lints are restated here.
# Clippy lints are omitted, as plain rustc rejects them.
RUSTC_LINTS = [
    "-Dkeyword_idents",
    "-Dmissing_debug_implementations",
    "-Dnon_ascii_idents",
    "-Drust_2021_incompatible_closure_captures",
    "-Drust_2021_incompatible_or_patterns",
    "-Dunsafe_code",
    "-Dunused_must_use",
]

def _tool_path_impl(ctx):
    entries = ["${pwd}/" + d for d in {f.dirname: None for f in ctx.files.tools}]
    if "PATH" in ctx.configuration.default_shell_env:
        entries.append(ctx.configuration.default_shell_env["PATH"])
    env = ctx.actions.declare_file(ctx.label.name + ".env")
    ctx.actions.write(env, "PATH={}\n".format(ctx.configuration.host_path_separator.join(entries)))
    return [DefaultInfo(files = depset([env]))]

tool_path = rule(
    implementation = _tool_path_impl,
    attrs = {"tools": attr.label_list(allow_files = True, cfg = "exec")},
    doc = "A `rustc_env_files` entry that puts `tools` ahead of the action's `PATH`.",
)

# Per system, the libraries a program adds to link a static library over Rust
# code, out of those rustc reports with `--print=native-static-libs`. A glibc
# compiler driver picks libgcc and libc itself, as `-static-libgcc` asks it to.
_SYSTEM_LIBS = {
    "@platforms//os:linux": "-lpthread -lm -ldl",
    "@platforms//os:macos": "-lSystem -lc -lm",
    "@platforms//os:windows": "-lkernel32 -lntdll -luserenv -lws2_32 -ldbghelp",
    "//bazel:linux_musl": "-lunwind -lc",
}

# `windres` writes the resource for current supported platform, x86-64.
_WINDRES_TARGET = "pe-x86-64"

def _crate(name, crate_features, deps, proc_macro_deps, portable):
    """Return the arguments each kind of crate shares."""
    return {
        "crate_features": crate_features + (select({
            "//bazel:portable_enabled": ["portable"],
            "//conditions:default": [],
        }) if portable else []),
        "crate_name": name.replace("-", "_"),
        "deps": all_crate_deps(normal = True) + deps,
        "proc_macro_deps": all_crate_deps(proc_macro = True) + proc_macro_deps,
        "srcs": native.glob(["src/**/*.rs"]),
    }

def target_library_rust(name, crate_features = [], deps = [], proc_macro_deps = [], portable = False):
    """A crate other crates depend on, built with the workspace lints.

    `crate_features`, `deps` and `proc_macro_deps` restate what the anchor
    resolves for the crate; the graph check holds them to it. A crate with a
    `portable` feature sets `portable`, which the portable profiles enable.
    """
    rust_library(
        name = name,
        rustc_flags = RUSTC_LINTS,
        visibility = ["//visibility:public"],
        **_crate(name, crate_features, deps, proc_macro_deps, portable)
    )

def target_macro_rust(name):
    """A crate of procedural macros, built with the workspace lints.

    Like Cargo, Bazel builds it for the exec platform only, as a dependency.
    `manual` keeps `//...` from also building it with the target's flags.
    """
    rust_proc_macro(
        name = name,
        rustc_flags = RUSTC_LINTS,
        tags = ["manual"],
        visibility = ["//visibility:public"],
        **_crate(name, [], [], [], False)
    )

def target_library_ffi(name, library_name, version_from, copyright, product, crate_features = [], deps = [], portable = False):
    """A crate a C library is built on, as a static and a shared library.

    Its files join those of the C library that depends on it.

    Args:
      name: Name of the crate.
      library_name: Name a C caller links, as in `-l<library_name>`.
      version_from: Crate whose manifest gives the version and description.
      copyright: Copyright notice a Windows DLL carries.
      product: Product a Windows DLL names.
      crate_features: Features of the crate.
      deps: Workspace crates it depends on.
      portable: Whether the crate has a `portable` feature.
    """
    manifest = manifest_of(version_from)
    version = manifest["version"]
    names = shared_names(library_name, version)
    crate = _crate(library_name, crate_features, deps, [], portable)

    # The graph check reads the crate off a name without these suffixes.
    static = name + "-static"
    shared = name + "-shared"

    rust_static_library(name = static, rustc_flags = RUSTC_LINTS, **crate)

    write_file(
        name = "rc",
        out = library_name + ".rc",
        content = resource_script(library_name, manifest, copyright, product),
        newline = "unix",
    )

    # The script has no directives, so windres compiles it without the C
    # preprocessor, which a sandboxed action cannot find.
    run_binary(
        name = "resource",
        srcs = [":rc"],
        outs = [library_name + ".res.o"],
        args = [
            "--no-preprocess",
            "--target=" + _WINDRES_TARGET,
            "--output-format=coff",
            "--input=$(execpath :rc)",
            "--output=$(execpath {}.res.o)".format(library_name),
        ],
        target_compatible_with = ["@platforms//os:windows"],
        tool = "//bazel:windres",
    )

    # rustc packs a macOS library's debug info with the `dsymutil` it finds on
    # `PATH`, so the environment's copy goes there.
    rust_shared_library(
        name = shared,
        compile_data = select({
            "@platforms//os:macos": ["//bazel:dsymutil"],
            "@platforms//os:windows": [":resource"],
            "//conditions:default": [],
        }),
        rustc_env_files = select({
            "@platforms//os:macos": ["//bazel:dsymutil_path"],
            "//conditions:default": [],
        }),
        # A program records the soname, or the install name on macOS, and
        # loads that file, so each carries the version that may break the ABI.
        #
        # Both libraries share a crate name and a directory, where rustc puts
        # the object files it names after the crate's metadata.
        rustc_flags = RUSTC_LINTS + ["-Cmetadata=shared"] + select({
            "@platforms//os:linux": [
                "-Clink-arg=-Wl,-soname," + names["@platforms//os:linux"].soname,
            ],
            "@platforms//os:macos": [
                "-Clink-arg=-Wl,-install_name,@rpath/" + names["@platforms//os:macos"].soname,
                "-Clink-arg=-Wl,-compatibility_version," + ".".join((abi(version).split(".") + ["0", "0"])[:3]),
                "-Clink-arg=-Wl,-current_version," + ".".join(release(version)),
            ],
            "@platforms//os:windows": ["-Clink-arg=$(execpath :resource)"],
            "//conditions:default": [],
        }),
        target_compatible_with = LINKED,
        **crate
    )

    library(
        name = name,
        archive = static,
        library = library_name,
        shared = select({
            "//bazel:static_install": None,
            "//conditions:default": shared,
        }),
        system_libs = select(_SYSTEM_LIBS | {"//conditions:default": ""}),
        version = version,
        visibility = ["//visibility:public"],
    )
