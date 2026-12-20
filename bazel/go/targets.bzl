"""Go targets."""

load("@rules_go//go:def.bzl", "go_binary", "go_library", "go_test")
load("@rules_pkg//pkg:providers.bzl", "PackageFilegroupInfo", "PackageFilesInfo")
load("//bazel/library:compat.bzl", "GO", "LINKED")
load("//bazel/library:library.bzl", "LibraryInfo", "installer")

# Where an installed module keeps the C libraries its packages link.
_LIBRARIES = "library/"

def _module_impl(ctx):
    root = ctx.file.module.short_path.removesuffix("go.mod")
    files = {"go.mod": ctx.file.module}
    for dep in ctx.attr.deps:
        for info, _ in dep[PackageFilegroupInfo].pkg_files:
            files.update(info.dest_src_map)

    # The sources find a library through pkg-config. Installed, it lies in the
    # module, at a path from the package.
    within = ctx.label.package.removeprefix(root.rstrip("/")).strip("/")
    up = "${SRCDIR}/" + "../" * (len(within.split("/")) if within else 0) + _LIBRARIES
    links = {}
    for dep in ctx.attr.libraries:
        info = dep[LibraryInfo]
        held = {path: file for path, file in info.files.items() if path.startswith("include/") or path.endswith(".a")}
        files.update({_LIBRARIES + path: file for path, file in held.items()})
        links["// #cgo !windows pkg-config: " + info.package] = "\n".join(
            ["// #cgo CFLAGS: -I{}include".format(up)] +
            ["// #cgo LDFLAGS: {}{}".format(up, path) for path in held if path.endswith(".a")] +
            # What pkg-config would add for the target, which no source names.
            (["// #cgo LDFLAGS: " + info.system_libs] if info.system_libs else []),
        )
    for source in ctx.files.sources:
        installed = ctx.actions.declare_file("module/" + source.basename)
        ctx.actions.expand_template(template = source, output = installed, substitutions = links)
        files[source.short_path.removeprefix(root)] = installed

    return [
        DefaultInfo(files = depset(files.values())),
        PackageFilegroupInfo(
            pkg_files = [(PackageFilesInfo(attributes = {"mode": "0644"}, dest_src_map = files), ctx.label)],
            pkg_dirs = [],
            pkg_symlinks = [],
        ),
    ]

_module = rule(
    implementation = _module_impl,
    attrs = {
        "deps": attr.label_list(providers = [PackageFilegroupInfo]),
        "libraries": attr.label_list(providers = [LibraryInfo]),
        "module": attr.label(allow_single_file = ["go.mod"], mandatory = True),
        "sources": attr.label_list(allow_files = [".go"], mandatory = True),
    },
    doc = "Lays a package out in its module, beside the C libraries it links.",
)

def target_library_go(name, package, sources, module = None, deps = [], libraries = [], install = True):
    """A Go package.

    With `install`, `<name>.install` lays the package out as a Go module that
    holds the C libraries it links, which a `replace` in `go.mod` can name.

    Args:
      name: Name of the package, which its sources declare.
      package: Path other packages import it by, which `go.mod` roots.
      sources: Sources of the package.
      module: The `go.mod` the package belongs to, which an installed package needs.
      deps: Go packages this one imports.
      libraries: C libraries it calls through cgo.
      install: Whether the package installs.
    """
    go_library(
        name = name,
        srcs = sources,
        cdeps = libraries,
        cgo = bool(libraries),
        importpath = package,
        # cgo links each package that calls C to learn what it imports.
        target_compatible_with = GO + (LINKED if libraries else []),
        visibility = ["//visibility:public"],
        deps = deps,
    )

    if install:
        _module(
            name = name + ".module",
            libraries = libraries,
            module = module,
            sources = sources,
            visibility = ["//visibility:public"],
            deps = [dep + ".module" for dep in deps],
        )
        installer(name + ".install", [name + ".module"])

def target_binary_go(name, sources, deps = [], test = False):
    """A Go program.

    Args:
      name: Name of the program.
      sources: Sources of the program.
      deps: Go packages the program imports.
      test: Whether `bazel test` runs the program.
    """
    (go_test if test else go_binary)(
        name = name,
        srcs = sources,
        target_compatible_with = GO + LINKED,
        deps = deps,
    )
