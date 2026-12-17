"""C and C++ targets."""

load("@rules_cc//cc:defs.bzl", "cc_binary", "cc_library", "cc_test")
load("@rules_pkg//pkg:mappings.bzl", "pkg_attributes", "pkg_files")
load("//bazel/library:compat.bzl", "CXX", "LINKED")
load("//bazel/library:library.bzl", "installer", "library")
load("//bazel/library:metadata.bzl", "manifest_of")

def _compat(sources):
    """Return what compiling `sources` asks of the platform."""
    return CXX if [source for source in sources if source.endswith(".cpp")] else []

def _copts():
    """Return the flags for private headers, which resolve from `src`.

    A program that is position independent links the code too.
    """
    return ["-I{}/src".format(native.package_name())] + select({
        "@platforms//os:windows": [],
        "//conditions:default": ["-fPIC"],
    })

def target_library_cc(name, sources = [], headers = [], deps = [], package = None, version_from = None, install = True, **kwargs):
    """A C or C++ library.

    With `install`, `<name>.install` lays the library out in a directory with
    its headers, its dependencies and a pkg-config definition. Without it, the
    library's files join those of the libraries that depend on it.

    Args:
      name: Name a caller links, as in `-l<name>`.
      sources: Sources and private headers.
      headers: Public headers, which lie under `include`.
      deps: Libraries this one builds on.
      package: Name the library installs under, which pkg-config finds it by.
      version_from: Crate whose manifest gives the version and description, `package` by default.
      install: Whether the library installs by itself.
      **kwargs: Further arguments of `cc_library`.
    """
    package = package or name
    manifest = manifest_of(version_from or package) if install else {}

    # The archive takes its name from the last part of the target's.
    objects = "objects/" + name
    cc_library(
        name = objects,
        srcs = sources,
        hdrs = headers,
        copts = _copts(),
        # An archive on every target, Windows included.
        linkstatic = True,
        strip_include_prefix = "include",
        target_compatible_with = _compat(sources),
        deps = deps,
        **kwargs
    )

    library(
        name = name,
        archive = objects,
        description = manifest.get("description"),
        headers = headers,
        library = name,
        package = package if install else None,
        version = manifest.get("version"),
        visibility = ["//visibility:public"],
        deps = deps,
    )

    if install:
        installer(name + ".install", [name])

def target_binary_cc(name, sources, headers = [], deps = [], install = True, test = False, **kwargs):
    """A C or C++ program.

    Args:
      name: Name of the program.
      sources: Sources of the program.
      headers: Headers the sources share.
      deps: Libraries the program links.
      install: Whether `<name>.install` lays the program out in `bin`. A test stays out of every installation.
      test: Whether `bazel test` runs the program.
      **kwargs: Further arguments of `cc_binary` or `cc_test`.
    """
    (cc_test if test else cc_binary)(
        name = name,
        srcs = sources + headers,
        copts = _copts(),
        target_compatible_with = LINKED + _compat(sources),
        deps = deps,
        **kwargs
    )

    if install and not test:
        pkg_files(
            name = name + ".files",
            srcs = [name],
            attributes = pkg_attributes(mode = "0755"),
            prefix = "bin",
        )
        installer(name + ".install", [name + ".files"])
