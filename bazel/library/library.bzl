"""C libraries over workspace crates, named and versioned from the manifest.

A crate `dash-<name>` becomes `libdash<name>`, which takes the version and
description of the crate it wraps.
"""

load("@bazel_skylib//rules:run_binary.bzl", "run_binary")
load("@bazel_skylib//rules:write_file.bzl", "write_file")
load("@crate_manifests//:manifests.bzl", "CRATES")
load("@rules_cc//cc:defs.bzl", "cc_library", "cc_test")
load("@rules_pkg//pkg:install.bzl", "pkg_install")
load("@rules_pkg//pkg:mappings.bzl", "pkg_files", "pkg_mklink")
load("//bazel/rust:manifest.bzl", "abi", "pkg_config", "release", "resource_script")
load("//bazel/rust:targets.bzl", "dash_rust_shared_library", "dash_rust_static_library")

# Per system, the libraries a program adds to link the static library, out of
# those rustc reports with `--print=native-static-libs`. A glibc compiler
# driver picks libgcc and libc itself, as `-static-libgcc` asks it to.
_NATIVE_STATIC_LIBS = {
    "@platforms//os:linux": "-lpthread -lm -ldl",
    "@platforms//os:macos": "-lSystem -lc -lm",
    "//bazel:linux_musl": "-lunwind -lc",
}

# Every binding builds on this package's crate and installs its headers.
_META = "//meta/ffi"

# `windres` writes the resource for current supported platform, x86-64.
_WINDRES_TARGET = "pe-x86-64"

_UNIX_ONLY = select({
    "@platforms//os:windows": ["@platforms//:incompatible"],
    "//conditions:default": [],
})

# musl targets get the static library alone. A shared library or a test
# program would need a musl dynamic link, which the sysroot leaves out.
_NOT_MUSL = select({
    "//bazel:linux_musl": ["@platforms//:incompatible"],
    "//conditions:default": [],
})

def _manifest(crate):
    """Return the entry of `crate` in `CRATES`."""
    if crate not in CRATES:
        fail("`{}` is absent from `CRATES`, list its `Cargo.toml` under `crate_manifests` in `MODULE.bazel`".format(crate))
    return CRATES[crate]

def _lib(crate):
    """Return the name a C caller links, `dashpow` for `dash-pow`."""
    return crate.replace("-", "")

def _package(crate):
    """Return the package of `crate`, `pkgs/p2p_core` for `dash-p2p-core`."""
    return "pkgs/" + crate.removeprefix("dash-").replace("-", "_")

def _check_package(crate, subpackage):
    expected = _package(crate) + "/ffi/" + subpackage
    if native.package_name() != expected:
        fail("the bindings to `{}` belong in `//{}`".format(crate, expected))

def _shared_names(crate):
    """Return per system the file names of the shared library of `crate`.

    `file` carries the full version and `soname` the ABI version, which a
    program records. `devname` is the plain name that `-l<lib>` finds.
    """
    lib = _lib(crate)
    version = _manifest(crate)["version"]
    full = ".".join(release(version))
    return {
        "@platforms//os:linux": struct(
            file = "lib{}.so.{}".format(lib, full),
            soname = "lib{}.so.{}".format(lib, abi(version)),
            devname = "lib{}.so".format(lib),
        ),
        "@platforms//os:macos": struct(
            file = "lib{}.{}.dylib".format(lib, full),
            soname = "lib{}.{}.dylib".format(lib, abi(version)),
            devname = "lib{}.dylib".format(lib),
        ),
    }

def dash_ffi_rust(crate, crate_features, portable = False, deps = []):
    """Define the static and shared libraries of the bindings to `crate`.

    Args:
      crate: Name of the crate the bindings wrap.
      crate_features: Features both libraries build with.
      portable: Whether the portable profiles enable the `portable` feature.
      deps: Workspace crates the bindings use besides `crate`.
    """
    _check_package(crate, "rust")
    lib = _lib(crate)
    manifest = _manifest(crate)
    version = manifest["version"]
    names = _shared_names(crate)
    common = {
        "crate_features": crate_features,
        "crate_name": lib,
        "deps": [
            "//{}:{}".format(_package(crate), crate),
            _META + ":dash-ffi-meta",
        ] + deps,
        "portable": portable,
        "visibility": ["//{}/ffi/c:__pkg__".format(_package(crate))],
    }

    dash_rust_static_library(name = crate + "-ffi", **common)

    write_file(
        name = "rc",
        out = lib + ".rc",
        content = resource_script(lib, manifest),
        newline = "unix",
    )

    # The script has no directives, so windres compiles it without the C
    # preprocessor, which a sandboxed action cannot find.
    run_binary(
        name = "resource",
        srcs = [":rc"],
        outs = [lib + ".res.o"],
        args = [
            "--no-preprocess",
            "--target=" + _WINDRES_TARGET,
            "--output-format=coff",
            "--input=$(execpath :rc)",
            "--output=$(execpath {}.res.o)".format(lib),
        ],
        target_compatible_with = ["@platforms//os:windows"],
        tool = "//bazel:windres",
    )

    # The graph check pairs a static library `<name>` with `<name>-shared`.
    dash_rust_shared_library(
        name = crate + "-ffi-shared",
        compile_data = select({
            "@platforms//os:windows": [":resource"],
            "//conditions:default": [],
        }),
        # A program records the soname, or the install name on macOS, and
        # loads that file, so each carries the version that may break the ABI.
        rustc_flags = select({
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
        target_compatible_with = _NOT_MUSL,
        **common
    )

def dash_ffi_c(crate, hdrs):
    """Define the C library over the bindings to `crate`, and its installer.

    The installer adds a pkg-config definition on Unix systems and puts the
    DLL under `bin` on Windows.

    Args:
      crate: Name of the crate the bindings wrap.
      hdrs: Public headers of the bindings, which lie under `include`.
    """
    _check_package(crate, "c")
    lib = _lib(crate)
    static = "//{}/ffi/rust:{}-ffi".format(_package(crate), crate)
    shared = static + "-shared"
    names = _shared_names(crate)

    # C callers link the crate statically through this target.
    cc_library(
        name = lib,
        hdrs = hdrs,
        defines = ["DASHPAY_STATIC"],
        strip_include_prefix = "include",
        visibility = ["//visibility:public"],
        deps = [
            _META + ":headers",
            static,
        ],
    )

    # Each test calls the C interface from C or C++, so the headers build in
    # both languages.
    for src in native.glob(["tests/*.c", "tests/*.cpp"]):
        cc_test(
            name = src.removeprefix("tests/").replace(".", "_"),
            srcs = [src],
            target_compatible_with = _NOT_MUSL,
            deps = [":" + lib],
        )

    write_file(
        name = "pkgconfig",
        out = crate + ".pc",
        content = select({
            os: pkg_config(crate, lib, _manifest(crate), libs)
            for os, libs in _NATIVE_STATIC_LIBS.items()
        }),
        newline = "unix",
        target_compatible_with = _UNIX_ONLY,
    )

    pkg_files(
        name = "include",
        srcs = hdrs,
        prefix = "include",
        strip_prefix = "include",
    )

    pkg_files(
        name = "lib",
        srcs = [static],
        prefix = "lib",
    )

    pkg_files(
        name = "lib_pkgconfig",
        srcs = [":pkgconfig"],
        prefix = "lib/pkgconfig",
        target_compatible_with = _UNIX_ONLY,
    )

    # Windows finds a DLL beside the executables, and Unix systems search
    # `lib`.
    pkg_files(
        name = "bin",
        srcs = [shared],
        prefix = "bin",
        target_compatible_with = ["@platforms//os:windows"],
    )

    # The library file carries the full version. The soname links to it, and
    # the dev name links to the soname.
    pkg_files(
        name = "lib_shared",
        srcs = [shared],
        prefix = "lib",
        renames = select({os: {shared: n.file} for os, n in names.items()}),
        target_compatible_with = _UNIX_ONLY + _NOT_MUSL,
    )

    pkg_mklink(
        name = "lib_soname",
        link_name = select({os: "lib/" + n.soname for os, n in names.items()}),
        target = select({os: n.file for os, n in names.items()}),
        target_compatible_with = _UNIX_ONLY + _NOT_MUSL,
    )

    pkg_mklink(
        name = "lib_devname",
        link_name = select({os: "lib/" + n.devname for os, n in names.items()}),
        target = select({os: n.soname for os, n in names.items()}),
        target_compatible_with = _UNIX_ONLY + _NOT_MUSL,
    )

    # `bazel run -c opt :install -- --destdir=<prefix>` lays out the prefix.
    # The installer runs on the host, so a cross build of `//...` leaves it
    # out.
    pkg_install(
        name = "install",
        srcs = [
            ":include",
            ":lib",
            _META + ":include",
        ] + select({
            "@platforms//os:windows": [":bin"],
            "//conditions:default": [
                ":lib_devname",
                ":lib_pkgconfig",
                ":lib_shared",
                ":lib_soname",
            ],
        }),
        target_compatible_with = _NOT_MUSL,
        tags = ["manual"],
    )
