"""A library as its users see it, with the files and facts they need."""

load("@platforms//host:constraints.bzl", "HOST_CONSTRAINTS")
load("@rules_cc//cc/common:cc_info.bzl", "CcInfo")
load("@rules_pkg//pkg:providers.bzl", "PackageFilegroupInfo", "PackageFilesInfo", "PackageSymlinkInfo")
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

    # A user compiles with this library's own macros, as each library it builds
    # on has its own definition. Windows has no import library, so every link
    # there is static and adds the system libraries.
    if ctx.attr.package:
        inherited = [d for dep in ctx.attr.deps if LibraryInfo in dep and dep[LibraryInfo].package for d in dep[CcInfo].compilation_context.defines.to_list()]
        defines = [d for d in ctx.attr.archive[CcInfo].compilation_context.defines.to_list() if d not in inherited]
        definition = ctx.actions.declare_file(ctx.attr.package + ".pc")
        ctx.actions.write(definition, "\n".join(pkg_config_lines(
            ctx.attr.package,
            name,
            {"description": ctx.attr.description, "version": version},
            defines = defines,
            libs = system_libs if windows else None,
            libs_private = None if windows else system_libs,
            requires = ", ".join(requires),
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

def _sh_quote(value):
    """Returns `value` as one word of a POSIX shell."""
    return "'" + value.replace("'", "'\"'\"'") + "'"

def _runfile(ctx, file):
    """Returns the path of `file` in the runfiles of the installer."""
    if file.short_path.startswith("../"):
        return file.short_path.removeprefix("../")
    return ctx.workspace_name + "/" + file.short_path

def _resolve(files, links, path):
    """Returns the file a chain of symbolic links from `path` ends at."""
    for _ in range(len(links) + 1):
        if path in files:
            return files[path]
        path = path.rpartition("/")[0] + "/" + links[path] if "/" in path else links[path]
    fail("`{}` links to no file".format(path))

def _sh_lines(ctx, files, modes, links):
    """Returns the script that lays the files out on a POSIX shell."""
    lines = [
        "#!/bin/sh",
        "# Lays the files of {} out under the directory `--destdir` names.".format(ctx.label),
        "set -eu",
        "case ${1-} in",
        "  --destdir=?*) destdir=${1#--destdir=} ;;",
        "  *) echo \"usage: $0 --destdir=<directory>\" >&2; exit 2 ;;",
        "esac",
        "case $destdir in /*) ;; *) destdir=${BUILD_WORKING_DIRECTORY:-$PWD}/$destdir ;; esac",
        "runfiles=${RUNFILES_DIR:-$0.runfiles}",
        "put() { mkdir -p \"$destdir/$(dirname \"$2\")\" && rm -f \"$destdir/$2\" && " +
        "cp \"$runfiles/$1\" \"$destdir/$2\" && chmod \"$3\" \"$destdir/$2\"; }",
        "link() { mkdir -p \"$destdir/$(dirname \"$2\")\" && rm -f \"$destdir/$2\" && ln -s \"$1\" \"$destdir/$2\"; }",
    ]
    for path, file in sorted(files.items()):
        lines.append("put {} {} {}".format(_sh_quote(_runfile(ctx, file)), _sh_quote(path), modes[path]))
    for path, target in sorted(links.items()):
        lines.append("link {} {}".format(_sh_quote(target), _sh_quote(path)))
    return lines

def _bat_lines(ctx, files, links):
    """Returns the script that lays the files out on Windows.

    The runfiles manifest names each file, as Windows builds have no runfiles
    tree by default. A symbolic link installs as a copy of its file.
    """
    copies = sorted(files.items()) + sorted([(path, _resolve(files, links, path)) for path in links])
    lines = [
        "@echo off",
        "rem Lays the files of {} out under the directory --destdir names.".format(ctx.label),
        "setlocal EnableExtensions DisableDelayedExpansion",
        "set \"arguments=%*\"",
        "if not defined arguments goto usage",
        "set \"arguments=%arguments:\"=%\"",
        "set \"destdir=%arguments:*--destdir=%\"",
        "if \"%destdir%\"==\"%arguments%\" goto usage",
        "set \"destdir=%destdir:~1%\"",
        "if not defined destdir goto usage",
        "if not \"%destdir:~1,1%\"==\":\" if not \"%destdir:~0,2%\"==\"\\\\\" set \"destdir=%BUILD_WORKING_DIRECTORY%\\%destdir%\"",
        "set \"manifest=%RUNFILES_MANIFEST_FILE%\"",
        "if not defined manifest set \"manifest=%~f0.runfiles_manifest\"",
    ]
    for path, file in copies:
        lines.append("call :put \"{}\" \"{}\" || exit /b 1".format(_runfile(ctx, file), path.replace("/", "\\")))
    lines.extend([
        "exit /b 0",
        ":put",
        "set \"source=\"",
        "for /f \"usebackq tokens=1,*\" %%a in (\"%manifest%\") do if \"%%a\"==\"%~1\" set \"source=%%b\"",
        "if not defined source (echo %~1 is missing from %manifest% 1>&2 & exit /b 1)",
        "for %%d in (\"%destdir%\\%~2\") do if not exist \"%%~dpd\" mkdir \"%%~dpd\"",
        "copy /Y \"%source:/=\\%\" \"%destdir%\\%~2\" >nul",
        "exit /b",
        ":usage",
        "echo usage: %~nx0 --destdir=^<directory^> 1>&2",
        "exit /b 2",
    ])
    return lines

def _installer_impl(ctx):
    files, modes, links = {}, {}, {}
    for src in ctx.attr.srcs:
        groups = src[PackageFilegroupInfo] if PackageFilegroupInfo in src else None
        for info in [info for info, _ in groups.pkg_files] if groups else [src[PackageFilesInfo]]:
            for path, file in info.dest_src_map.items():
                files[path] = file
                modes[path] = info.attributes.get("mode", "0644")
        for info in [info for info, _ in groups.pkg_symlinks] if groups else []:
            links[info.destination] = info.target

    script = ctx.actions.declare_file(ctx.label.name + (".bat" if ctx.attr.windows_host else ".sh"))
    lines = _bat_lines(ctx, files, links) if ctx.attr.windows_host else _sh_lines(ctx, files, modes, links)
    ctx.actions.write(script, "\r\n".join(lines) + "\r\n" if ctx.attr.windows_host else "\n".join(lines) + "\n", is_executable = True)
    return [DefaultInfo(executable = script, runfiles = ctx.runfiles(files = files.values()))]

_installer = rule(
    implementation = _installer_impl,
    attrs = {
        "srcs": attr.label_list(providers = [[PackageFilegroupInfo], [PackageFilesInfo]]),
        "windows_host": attr.bool(doc = "Whether the installer runs on Windows."),
    },
    executable = True,
    doc = "Lays files out under a directory, on the machine that runs Bazel.",
)

def installer(name, files):
    """`bazel run -c opt :<name> -- --destdir=<directory>` lays `files` out.

    The installer is a script for the machine that runs Bazel, so it lays out
    the files of any platform `--platforms` names.
    """
    _installer(
        name = name,
        srcs = files,
        tags = ["manual"],
        windows_host = "@platforms//os:windows" in HOST_CONSTRAINTS,
    )
