"""What a C library installs beside its code, written from its crate's manifest.

A library's file names, pkg-config definition and Windows version resource
restate the name, description and version its crate's `Cargo.toml` holds.
"""

load("@crate_manifests//:manifests.bzl", "CRATES")

def release(version):
    """Return the major, minor and patch of `version`, as strings."""
    return version.partition("+")[0].partition("-")[0].split(".")

def abi(version):
    """Return the part of `version` a shared library's name carries.

    Below 1.0 a minor release may break the ABI, and below 0.1 a patch release
    may, so the name keeps each number up to the first nonzero one.

    Args:
      version: Version of the crate the library wraps.

    Returns:
      The leading numbers of `version`, joined by dots.
    """
    major, minor, patch = release(version)[:3]
    if major != "0":
        return major
    if minor != "0":
        return major + "." + minor
    return major + "." + minor + "." + patch

def manifest_of(crate):
    """Return the description and version the manifest of `crate` holds."""
    if crate not in CRATES:
        fail("`{}` is absent from `CRATES`, list its `Cargo.toml` under `crate_manifests` in `MODULE.bazel`".format(crate))
    return CRATES[crate]

def shared_names(library, version):
    """Return per system the file names of the shared library `library`.

    `file` carries the full version and `soname` the ABI version, which a
    program records. `devname` is the plain name that `-l<library>` finds.
    """
    full = ".".join(release(version))
    return {
        "@platforms//os:linux": struct(
            file = "lib{}.so.{}".format(library, full),
            soname = "lib{}.so.{}".format(library, abi(version)),
            devname = "lib{}.so".format(library),
        ),
        "@platforms//os:macos": struct(
            file = "lib{}.{}.dylib".format(library, full),
            soname = "lib{}.{}.dylib".format(library, abi(version)),
            devname = "lib{}.dylib".format(library),
        ),
    }

def resource_script(lib, manifest, copyright, product):
    """Return the lines of the Windows version resource of `lib`.

    `manifest` is the entry of the crate in `CRATES`, and `copyright` and
    `product` are the strings a file's properties show beside it.
    """

    # A Windows resource takes the version as four numbers.
    numbers = ",".join((release(manifest["version"]) + ["0", "0", "0"])[:4])
    values = [
        ("FileDescription", manifest["description"]),
        ("FileVersion", manifest["version"]),
        ("InternalName", lib),
        ("LegalCopyright", copyright),
        ("OriginalFilename", lib + ".dll"),
        ("ProductName", product),
        ("ProductVersion", manifest["version"]),
    ]

    # The file runs on Windows NT (0x40004) as a DLL (0x2). Its strings are in
    # US English (0x409) and UTF-16 (1200), which the block name 040904b0
    # repeats in hexadecimal.
    return [
        "1 VERSIONINFO",
        "FILEVERSION " + numbers,
        "PRODUCTVERSION " + numbers,
        "FILEOS 0x40004",
        "FILETYPE 0x2",
        "BEGIN",
        "  BLOCK \"StringFileInfo\"",
        "  BEGIN",
        "    BLOCK \"040904b0\"",
        "    BEGIN",
    ] + [
        "      VALUE \"{}\", \"{}\"".format(key, value)
        for key, value in values
    ] + [
        "    END",
        "  END",
        "  BLOCK \"VarFileInfo\"",
        "  BEGIN",
        "    VALUE \"Translation\", 0x409, 1200",
        "  END",
        "END",
        "",
    ]

def pkg_config_lines(name, lib, manifest, defines = [], libs = None, libs_private = None, requires = None):
    """Return the lines of the pkg-config definition `name` of `lib`.

    `manifest` is the entry of the wrapped crate in `CRATES`. `defines` are
    the macros a user compiles with. `libs` lists the system libraries every
    link adds, `libs_private` those a static link adds, and `requires` the
    definition `lib` builds on.
    """
    return [
        "prefix=${pcfiledir}/../..",
        "includedir=${prefix}/include",
        "libdir=${prefix}/lib",
        "",
        "Name: " + name,
        "Description: " + manifest["description"],
        "Version: " + manifest["version"],
        "Cflags: " + " ".join(["-I${includedir}"] + ["-D" + define for define in defines]),
        "Libs: " + " ".join(["-L${libdir}", "-l" + lib] + ([libs] if libs else [])),
    ] + (["Libs.private: " + libs_private] if libs_private else []) + (
        ["Requires: " + requires] if requires else []
    ) + [""]
