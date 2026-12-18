"""Defines a C and C++ toolchain over the compilers `repository.bzl` wraps."""

load("@rules_cc//cc/toolchains:args.bzl", "cc_args")
load("@rules_cc//cc/toolchains:artifacts.bzl", "cc_artifact_name_pattern")
load("@rules_cc//cc/toolchains:tool.bzl", "cc_tool")
load("@rules_cc//cc/toolchains:tool_map.bzl", "cc_tool_map")
load("@rules_cc//cc/toolchains:toolchain.bzl", "cc_toolchain")
load("//bazel/rust:workspace.bzl", "TRIPLES")
load(":repository.bzl", "constraints")

_ACTIONS = "@rules_cc//cc/toolchains/actions:"
_FEATURES = "@rules_cc//cc/toolchains/features:"
_LEGACY = "@rules_cc//cc/toolchains/args:experimental_replace_legacy_action_config_features"

def env_cc_toolchain(name, dsymutil, host, include_dirs, strip, suffix, triple):
    """Defines the C and C++ toolchain over the wrapped tools of this package.

    Args:
      name: Name of the toolchain, which `registered` offers for resolution.
      dsymutil: Whether the package wraps a `dsymutil` the linker driver runs.
      host: Triple the tools run on.
      include_dirs: Directories the compilers search for system headers.
      strip: Whether the environment provides `strip`.
      suffix: What the file name of each wrapped tool ends in.
      triple: Triple the tools build for.
    """

    # Bazel names every output as Linux does unless told otherwise.
    patterns = []
    if TRIPLES[triple][1] == "windows":
        for category, extension in [("dynamic_library", ".dll"), ("executable", ".exe")]:
            cc_artifact_name_pattern(
                name = category,
                category = "@rules_cc//cc/toolchains/artifacts:" + category,
                extension = extension,
                prefix = "",
            )
            patterns.append(":" + category)

    for tool in ["ar", "cc"] + (["strip"] if strip else []):
        cc_tool(name = tool + "_tool", src = tool + suffix)

    cc_tool(
        name = "c++_tool",
        src = "c++" + suffix,
        data = ["dsymutil" + suffix] if dsymutil else [],
    )

    cc_tool_map(
        name = "tools",
        tools = {
            _ACTIONS + "ar_actions": ":ar_tool",
            _ACTIONS + "assembly_actions": ":cc_tool",
            _ACTIONS + "c_compile": ":cc_tool",
            _ACTIONS + "cpp_compile_actions": ":c++_tool",
            _ACTIONS + "link_actions": ":c++_tool",
        } | ({_ACTIONS + "strip": ":strip_tool"} if strip else {}),
    )

    # Bazel checks each header a compile reads against its declared inputs,
    # and the system headers lie outside the workspace.
    cc_args(
        name = "system_headers",
        actions = [_ACTIONS + "compile_actions"],
        allowlist_absolute_include_directories = include_dirs,
        args = ["-fno-common"],
    )

    cc_args(
        name = "cxx_standard",
        actions = [_ACTIONS + "cpp_compile_actions"],
        args = ["-std=c++20"],
    )

    cc_args(
        name = "debug",
        actions = [_ACTIONS + "compile_actions"],
        args = ["-g"],
        requires_any_of = [_FEATURES + "dbg"],
    )

    cc_args(
        name = "optimize",
        actions = [_ACTIONS + "compile_actions"],
        args = [
            "-O2",
            "-DNDEBUG",
        ],
        requires_any_of = [_FEATURES + "opt"],
    )

    # A program carries the MinGW runtime, whose DLLs no test finds on `PATH`.
    cc_args(
        name = "static_runtime",
        actions = [_ACTIONS + "link_executable_actions"],
        args = ["-static"],
    )

    cc_toolchain(
        name = name,
        args = [
            ":system_headers",
            ":cxx_standard",
            ":debug",
            ":optimize",
        ] + ([":static_runtime"] if TRIPLES[triple][1] == "windows" else []),
        artifact_name_patterns = patterns,
        enabled_features = [_LEGACY],
        known_features = [_LEGACY],
        tool_map = ":tools",
        visibility = ["//visibility:public"],
    )

    native.toolchain(
        name = "registered",
        exec_compatible_with = constraints(host),
        target_compatible_with = constraints(triple),
        toolchain = ":" + name,
        toolchain_type = "@bazel_tools//tools/cpp:toolchain_type",
    )
