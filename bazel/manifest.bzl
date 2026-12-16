"""Crate manifests, and the manifests of the C libraries over them.

A library's pkg-config definition and Windows version resource restate the
name, description and version its crate's `Cargo.toml` holds.
"""

_COPYRIGHT = "Copyright (c) 2026-present, The Dash Core developers"

_PRODUCT = "Dash Base SDK"

def _package_field(text, key, manifest):
    """Return the string `key` holds under `[package]` in `text`."""
    section = ""
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("["):
            section = line
        elif section == "[package]" and line.partition("=")[0].strip() == key:
            value = line.partition("=")[2].strip()
            if len(value) < 2 or value[0] != "\"" or value[-1] != "\"" or "\"" in value[1:-1]:
                fail("{}: `{}` is not a literal string".format(manifest, key))
            return value[1:-1]
    fail("{}: `[package]` has no `{}`".format(manifest, key))

def _check_description(description, manifest):
    """Fail on a character a resource script or pkg-config would alter."""
    for c in description.elems():
        # Printable ASCII runs from the space to the tilde.
        if c < " " or c > "~" or c in "\"\\":
            fail("{}: `description` holds {}, which a resource script cannot quote".format(manifest, repr(c)))
        if c in "#$":
            fail("{}: `description` holds {}, which pkg-config expands".format(manifest, repr(c)))

def _crate_manifests_impl(rctx):
    crates = {}
    for manifest in rctx.attr.manifests:
        # Reading a label watches it, so an edit to the manifest refetches.
        text = rctx.read(manifest)
        name = _package_field(text, "name", manifest)
        if name in crates:
            fail("{}: another manifest also names `{}`".format(manifest, name))
        crates[name] = {
            key: _package_field(text, key, manifest)
            for key in ("description", "version")
        }
        _check_description(crates[name]["description"], manifest)
    rctx.file("BUILD.bazel", "")
    rctx.file("manifests.bzl", "CRATES = {}\n".format(json.encode_indent(crates, indent = "    ")))
    return rctx.repo_metadata(reproducible = True)

crate_manifests = repository_rule(
    implementation = _crate_manifests_impl,
    attrs = {
        "manifests": attr.label_list(
            allow_files = ["Cargo.toml"],
            mandatory = True,
            doc = "Manifests of the crates to expose.",
        ),
    },
    doc = "Exposes `CRATES`, each crate's description and version keyed by its name.",
)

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

def resource_script(lib, manifest):
    """Return the lines of the Windows version resource of `lib`.

    `manifest` is the entry of the wrapped crate in `CRATES`.
    """

    # A Windows resource takes the version as four numbers.
    numbers = ",".join((release(manifest["version"]) + ["0", "0", "0"])[:4])
    values = [
        ("FileDescription", manifest["description"]),
        ("FileVersion", manifest["version"]),
        ("InternalName", lib),
        ("LegalCopyright", _COPYRIGHT),
        ("OriginalFilename", lib + ".dll"),
        ("ProductName", _PRODUCT),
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

def pkg_config(crate, lib, manifest, libs_private):
    """Return the lines of the pkg-config definition of `lib`.

    `manifest` is the entry of `crate` in `CRATES`. `libs_private` lists the
    system libraries a static link adds.
    """
    return [
        "prefix=${pcfiledir}/../..",
        "includedir=${prefix}/include",
        "libdir=${prefix}/lib",
        "",
        "Name: " + crate,
        "Description: " + manifest["description"],
        "Version: " + manifest["version"],
        "Cflags: -I${includedir}",
        "Libs: -L${libdir} -l" + lib,
        "Libs.private: " + libs_private,
        "",
    ]
