"""A library as its users see it, with the files and facts they need."""

load("@rules_cc//cc/common:cc_info.bzl", "CcInfo")
load("@rules_pkg//pkg:install.bzl", "pkg_install")
load("@rules_pkg//pkg:providers.bzl", "PackageFilegroupInfo", "PackageFilesInfo", "PackageSymlinkInfo")
load(":compat.bzl", "INSTALLED")
load(":metadata.bzl", "pkg_config_lines", "shared_names")

LibraryInfo = provider(
    doc = "What a library brings to the prefix of a library over it.",
    fields = {
        "files": "Files by their path in the prefix.",
        "links": "Targets of symbolic links by their path in the prefix.",
        "package": "Name pkg-config finds the library by, or None where its files join those of its users.",
        "system_libs": "Flags that link what the system provides.",
    },
)

def _library_impl(ctx):
    name = ctx.attr.library
    version = ctx.attr.version
    windows = ctx.target_platform_has_constraint(ctx.attr._windows[platform_common.ConstraintValueInfo])
    macos = ctx.target_platform_has_constraint(ctx.attr._macos[platform_common.ConstraintValueInfo])
    files, links, requires, system_libs = {}, {}, [], [ctx.attr.system_libs]

    for dep in ctx.attr.deps:
        if LibraryInfo in dep:
            files.update(dep[LibraryInfo].files)
            links.update(dep[LibraryInfo].links)
            if dep[LibraryInfo].package:
                requires.append(dep[LibraryInfo].package)
            else:
                system_libs.append(dep[LibraryInfo].system_libs)
    system_libs = " ".join([libs for libs in system_libs if libs])

    include = ctx.label.package + "/include/"
    for header in ctx.files.headers:
        files["include/" + header.short_path.removeprefix(include)] = header
    for archive in ctx.files.archive:
        files["lib/" + archive.basename] = archive

    # Windows finds a DLL beside the executables. Elsewhere the file carries
    # the full version, the soname links to it and the plain name to that.
    for shared in ctx.files.shared:
        if windows:
            files["bin/" + shared.basename] = shared
        else:
            names = shared_names(name, version)["@platforms//os:" + ("macos" if macos else "linux")]
            files["lib/" + names.file] = shared
            links["lib/" + names.soname] = names.file
            links["lib/" + names.devname] = names.soname

    # Windows has no pkg-config.
    if ctx.attr.package and not windows:
        definition = ctx.actions.declare_file(ctx.attr.package + ".pc")
        ctx.actions.write(definition, "\n".join(pkg_config_lines(
            ctx.attr.package,
            name,
            {"description": ctx.attr.description, "version": version},
            system_libs,
            ", ".join(requires),
        )))
        files["lib/pkgconfig/" + definition.basename] = definition

    return [
        # The installer reads the files from here.
        DefaultInfo(files = depset(files.values())),
        ctx.attr.archive[CcInfo],
        LibraryInfo(files = files, links = links, package = ctx.attr.package or None, system_libs = system_libs),
        PackageFilegroupInfo(
            pkg_files = [(PackageFilesInfo(attributes = {"mode": "0644"}, dest_src_map = files), ctx.label)],
            pkg_dirs = [],
            pkg_symlinks = [
                (PackageSymlinkInfo(attributes = {}, destination = link, target = target), ctx.label)
                for link, target in links.items()
            ],
        ),
    ]

library = rule(
    implementation = _library_impl,
    attrs = {
        "archive": attr.label(mandatory = True, providers = [CcInfo], doc = "Target that compiles the library."),
        "deps": attr.label_list(doc = "Libraries this one builds on."),
        "description": attr.string(),
        "headers": attr.label_list(allow_files = True, doc = "Public headers, which lie under `include`."),
        "library": attr.string(mandatory = True, doc = "Name a caller links, as in `-l<library>`."),
        "package": attr.string(doc = "Name to install the library under, where it installs by itself."),
        "shared": attr.label(doc = "Target that builds the shared library."),
        "system_libs": attr.string(doc = "Flags that link what the system provides."),
        "version": attr.string(),
        "_macos": attr.label(default = "@platforms//os:macos"),
        "_windows": attr.label(default = "@platforms//os:windows"),
    },
    doc = "Joins a compiled library with the files and facts its users need.",
)

def installer(name, files):
    """`bazel run -c opt :<name> -- --destdir=<directory>` lays `files` out.

    The installer runs on the host, so a cross build of `//...` leaves it out.
    """
    pkg_install(
        name = name,
        srcs = files,
        tags = ["manual"],
        target_compatible_with = INSTALLED,
    )
