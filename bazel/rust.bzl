"""Flags and rules shared by every Bazel-built Rust crate."""

load("@crates//:defs.bzl", "all_crate_deps")
load("@rules_rust//rust:defs.bzl", "rust_library", "rust_proc_macro", "rust_shared_library", "rust_static_library")

# rules_rust ignores `[lints]`, so the workspace denies are restated here.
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

def _crate_attrs(name, crate_features, deps, proc_macro_deps, portable, rustc_flags = []):
    """The attributes every kind of workspace crate shares."""
    return {
        "crate_features": crate_features + (select({
            "//bazel:portable_enabled": ["portable"],
            "//conditions:default": [],
        }) if portable else []),
        "crate_name": name.replace("-", "_"),
        "deps": all_crate_deps(normal = True) + deps,
        "name": name,
        "proc_macro_deps": all_crate_deps(proc_macro = True) + proc_macro_deps,
        "rustc_flags": RUSTC_LINTS + rustc_flags,
        "srcs": native.glob(["src/**/*.rs"]),
    }

def dash_rust_library(name, crate_features, deps = [], proc_macro_deps = [], portable = False):
    """A workspace crate, built with the workspace lints.

    `crate_features`, `deps` and `proc_macro_deps` restate what the anchor
    resolves for the crate; the graph check holds them to it. A crate with a
    `portable` feature sets `portable`, which the portable profiles enable.
    """
    rust_library(
        visibility = ["//visibility:public"],
        **_crate_attrs(name, crate_features, deps, proc_macro_deps, portable)
    )

def dash_rust_shared_library(name, crate_features, deps = [], proc_macro_deps = [], portable = False, rustc_flags = [], **kwargs):
    """A workspace crate built as a shared library, for FFI.

    Takes the arguments of `dash_rust_library`. `rustc_flags` adds to the
    workspace lints, and the rest goes to `rust_shared_library`.
    """

    # rustc packs a macOS library's debug info with the `dsymutil` it finds on
    # `PATH`, so the pinned LLVM's copy goes there.
    rust_shared_library(
        compile_data = kwargs.pop("compile_data", []) + select({
            "@platforms//os:macos": ["//bazel:llvm_dsymutil"],
            "//conditions:default": [],
        }),
        rustc_env_files = kwargs.pop("rustc_env_files", []) + select({
            "@platforms//os:macos": ["//bazel:dsymutil_path"],
            "//conditions:default": [],
        }),
        **(_crate_attrs(name, crate_features, deps, proc_macro_deps, portable, rustc_flags) | kwargs)
    )

def dash_rust_static_library(name, crate_features, deps = [], proc_macro_deps = [], portable = False, rustc_flags = [], **kwargs):
    """A workspace crate built as a static library, for FFI.

    Takes the arguments of `dash_rust_library`. `rustc_flags` adds to the
    workspace lints, and the rest goes to `rust_static_library`.
    """
    rust_static_library(
        **(_crate_attrs(name, crate_features, deps, proc_macro_deps, portable, rustc_flags) | kwargs)
    )

def dash_rust_proc_macro(name):
    """A workspace proc macro, built with the workspace lints.

    Like Cargo, Bazel builds it for the exec platform only, as a dependency.
    `manual` keeps `//...` from also building it with the target's flags.
    """
    rust_proc_macro(
        name = name,
        srcs = native.glob(["src/**/*.rs"]),
        crate_name = name.replace("-", "_"),
        rustc_flags = RUSTC_LINTS,
        tags = ["manual"],
        visibility = ["//visibility:public"],
        deps = all_crate_deps(normal = True),
    )
