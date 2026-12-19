"""Finds the compilers of the environment and wraps them for the toolchains.

The repository rule reads what `cc-rs` and Cargo read, `CC_<triple>`,
`CXX_<triple>`, `AR_<triple>` and their flags, plus the `rustc` in front of it.
`cc.bzl` and `rust.bzl` turn what it wraps into registered toolchains, and
rules_go does so for the `go` on `PATH`.
"""

load("//bazel/rust:workspace.bzl", "TRIPLES")

# Tools a target may lack. A missing one becomes a script that says so when
# run, so a build that never needs the tool is unaffected.
_OPTIONAL_TOOLS = ["dlltool", "strip", "windres"]

# Where GCC and Clang search besides their own directories. A cross compiler
# from Guix reads the `CROSS_` ones.
_SEARCH_PATHS = [
    prefix + name
    for prefix in ["", "CROSS_"]
    for name in ["COMPILER_PATH", "CPATH", "CPLUS_INCLUDE_PATH", "C_INCLUDE_PATH", "LIBRARY_PATH"]
]

# How Go names the CPUs and systems `TRIPLES` holds where it differs.
_GO_CPUS = {
    "aarch64": "arm64",
    "armv7": "arm",
    "ppc": "ppc64",
    "riscv64": "riscv64",
    "x86_64": "amd64",
}

_GO_SYSTEMS = {"macos": "darwin"}

def constraints(name):
    """Returns the constraints a platform of the triple `name` meets.

    rules_rust gives a musl triple the constraints of its glibc twin, so the
    C library tells the two apart.
    """
    cpu, os, libc, _ = TRIPLES[name]
    return ["@platforms//cpu:" + cpu, "@platforms//os:" + os] + (["@@//bazel:" + libc] if libc else [])

def _getenv(rctx, names):
    """Returns the first non-empty variable among `names`."""
    for name in names:
        value = rctx.getenv(name, "").strip()
        if value:
            return value
    return None

def _resolve(rctx, program):
    """Returns the path of `program`, given as a path or a name on `PATH`."""
    if program.startswith("/") or program[1:2] == ":":
        path = rctx.path(program)
        return path if path.exists else None
    return None if "/" in program or "\\" in program else rctx.which(program)

def _find(rctx, names, programs):
    """Returns the tool a variable names, or the first of `programs` on `PATH`."""
    value = _getenv(rctx, names)
    for program in ([value] if value else programs):
        path = _resolve(rctx, program)
        if path:
            return path
    if value:
        fail("`{}` names `{}`, which does not exist".format(names[0], value))
    return None

def _find_compiler(rctx, names, programs):
    """Returns the compiler `_find` would and the flags its variable adds.

    As `cc-rs` does, a value that names no file is a command, whose first word
    is the program.
    """
    value = _getenv(rctx, names)
    if not value or _resolve(rctx, value):
        return _find(rctx, names, programs), ""
    program, _, flags = value.partition(" ")
    path = _resolve(rctx, program)
    if not path:
        fail("`{}` names `{}`, which does not exist".format(names[0], program))
    return path, flags.strip()

def _is_windows(rctx):
    return rctx.os.name.lower().startswith("windows")

def _suffix(rctx):
    """Returns what the file name of a wrapper ends in for the host to run it."""
    return ".bat" if _is_windows(rctx) else ""

def _quote(value):
    """Returns `value` as one word of a POSIX shell."""
    return "'" + str(value).replace("'", "'\"'\"'") + "'"

def _bat(value):
    """Returns `value` as text of a batch file, where `%` starts a variable."""
    return str(value).replace("%", "%%")

def _wrap(rctx, out, path, flags = ""):
    """Writes a program at `out` that runs `path` with `flags`.

    The tool keeps the name it was installed under, which a driver may read to
    find its own files or pick its language. An action runs with an empty
    environment, so the program also sets the search paths.
    """
    rctx.watch(path)
    exports = {name: rctx.getenv(name) for name in _SEARCH_PATHS if rctx.getenv(name)}

    # The wrapper names the tool by its path alone. Its version, kept in a
    # comment, makes an action cache tell a replaced tool from the old one.
    version = rctx.execute([path, "--version"]).stdout.strip().partition("\n")[0]
    version = "".join([c for c in version.elems() if c >= " " and c <= "~" and c not in "%&|<>^"])
    if _is_windows(rctx):
        # The programs a driver starts load their DLLs from its directory.
        exports = {name: _bat(value) for name, value in exports.items()}
        exports["PATH"] = "{};%PATH%".format(_bat(path.dirname))
        lines = ["@echo off", "rem " + version] + ["set \"{}={}\"".format(*item) for item in exports.items()]
        rctx.file(
            out + ".bat",
            "\r\n".join(lines + ["\"{}\" {} %*".format(_bat(str(path).replace("/", "\\")), _bat(flags)), ""]),
            executable = True,
        )
        return
    lines = ["#!/bin/sh", "# " + version] + ["export {}={}".format(name, _quote(value)) for name, value in exports.items()]
    rctx.file(out, "\n".join(lines + ["exec {} {} \"$@\"".format(_quote(path), flags), ""]), executable = True)

def _wrap_ar(rctx, out, path):
    """Writes a script at `out` that runs the archiver at `path`.

    Bazel asks every archiver for deterministic members with `D`, which
    Apple's `ar` does not know, so the script drops the modifier for it.
    """
    if not _is_windows(rctx):
        probe = rctx.execute([path, "rcsD", "probe.a", "/dev/null"])
        rctx.delete("probe.a")
        if probe.return_code != 0:
            rctx.watch(path)
            rctx.file(
                out,
                "#!/bin/sh\n[ \"$1\" = rcsD ] && shift && set -- rcs \"$@\"\nexec {} \"$@\"\n".format(_quote(path)),
                executable = True,
            )
            return
    _wrap(rctx, out, path)

def _stub(rctx, out, tool, name):
    """Writes a program at `out` that reports the missing `tool` for `name`."""
    if _is_windows(rctx):
        rctx.file(out + ".bat", "@echo the environment provides no {} for {} 1>&2\r\n@exit /b 1\r\n".format(tool, name))
        return
    rctx.file(
        out,
        "#!/bin/sh\necho 'the environment provides no {} for {}' >&2\nexit 1\n".format(tool, name),
        executable = True,
    )

def _optional_targets(rctx):
    """Returns the rules that name each optional tool without its suffix."""
    suffix = _suffix(rctx)
    if not suffix:
        return "exports_files({})\n".format(repr(_OPTIONAL_TOOLS))
    return "".join([
        "alias(name = {}, actual = {}, visibility = [\"//visibility:public\"])\n".format(repr(tool), repr(tool + suffix))
        for tool in _OPTIONAL_TOOLS
    ])

def _include_dirs(rctx, wrapper, language):
    """Returns the directories the compiler `wrapper` runs searches for headers.

    The wrapper reads the flags as every compile does.
    """
    result = rctx.execute([rctx.path(wrapper + _suffix(rctx)), "-E", "-x", language, "-v", "NUL" if _is_windows(rctx) else "/dev/null"])
    if result.return_code != 0:
        fail("`{}` cannot preprocess {}:\n{}".format(wrapper, language, result.stderr))
    dirs = []
    listing = result.stderr.partition("#include <...>")[2].partition("End of search list")[0]
    for line in listing.splitlines()[1:]:
        path = line.strip().removesuffix(" (framework directory)")
        dirs.append(str(rctx.path(path).realpath) if rctx.path(path).exists else path)
        dirs.append(path)
    return dirs

def _wrap_cc(rctx, name, host, dsymutil):
    """Wraps the C toolchain of `name` as a package `cc.bzl` defines.

    Returns whether the environment has a C++ compiler for `name`.
    """
    key = name.replace("-", "_")
    native = name == host

    def variable(stem):
        return [stem + "_" + key] + ([stem] if native else [])

    cc, cc_flags = _find_compiler(rctx, variable("CC"), ["cc", "gcc", "clang"] if native else [])

    # A target with no C++ compiler runs its C compiler for every action.
    cxx, cxx_flags = _find_compiler(rctx, variable("CXX"), ["c++", "g++", "clang++"] if native else [])
    has_cxx = bool(cxx)
    if not has_cxx:
        cxx, cxx_flags = cc, cc_flags

    # The binary tools are LLVM's, which serve every object format and run on
    # every host.
    ar = _find(rctx, variable("AR"), ["llvm-ar"])
    package = "cc/{}/".format(name)

    optional = {
        "dlltool": _find(rctx, variable("DLLTOOL"), ["llvm-dlltool"]),
        "strip": _find(rctx, variable("STRIP"), ["llvm-strip"]),
        # The version resource of a DLL is written for LLVM's `windres`.
        "windres": _find(rctx, variable("WINDRES"), ["llvm-windres"]),
    }

    # The Go linker packs the debug info of a macOS program with the
    # `dsymutil` beside the linker it runs.
    if TRIPLES[name][1] == "macos" and dsymutil:
        _wrap(rctx, package + "dsymutil", dsymutil)

    for tool in _OPTIONAL_TOOLS:
        if optional[tool]:
            _wrap(rctx, package + tool, optional[tool])
        else:
            _stub(rctx, package + tool, tool, name)

    if not (cc and cxx and ar):
        rctx.file(package + "BUILD.bazel", _optional_targets(rctx))
        return False

    cflags = " ".join([cc_flags, _getenv(rctx, variable("CFLAGS")) or ""]).strip()
    cxxflags = " ".join([cxx_flags, _getenv(rctx, variable("CXXFLAGS")) or ""]).strip()

    # Links run the C++ driver, which is the C compiler with every C flag where
    # there is no C++ compiler.
    if not has_cxx:
        cxxflags = cflags
    _wrap(rctx, package + "cc", cc, cflags)
    _wrap(rctx, package + "c++", cxx, cxxflags)
    _wrap_ar(rctx, package + "ar", ar)
    include_dirs = _include_dirs(rctx, package + "cc", "c")
    if has_cxx:
        include_dirs += _include_dirs(rctx, package + "c++", "c++")
    include_dirs = {d: None for d in include_dirs}
    rctx.file(package + "BUILD.bazel", """\
load("@@//bazel/toolchains:cc.bzl", "env_cc_toolchain")

{tools}
env_cc_toolchain(
    name = "toolchain",
    dsymutil = {dsymutil},
    host = {host},
    include_dirs = {include_dirs},
    strip = {strip},
    suffix = {suffix},
    triple = {triple},
)
""".format(
        host = repr(host),
        triple = repr(name),
        include_dirs = repr(list(include_dirs)),
        strip = repr(bool(optional["strip"])),
        dsymutil = repr(TRIPLES[name][1] == "macos" and bool(dsymutil)),
        suffix = repr(_suffix(rctx)),
        tools = _optional_targets(rctx),
    ))
    return has_cxx

def _rustc(rctx):
    """Links the sysroot of the environment's `rustc`, and returns its facts."""
    rustc = _find(rctx, ["RUSTC"], ["rustc"])
    if not rustc:
        fail("the environment has no `rustc`")

    # A rustup proxy picks its toolchain from the directory it runs in.
    root = str(rctx.workspace_root)
    rctx.watch(rctx.workspace_root.get_child("rust-toolchain.toml"))
    verbose = rctx.execute([rustc, "-vV"], working_directory = root)
    sysroot = rctx.execute([rustc, "--print", "sysroot"], working_directory = root)
    if verbose.return_code != 0 or sysroot.return_code != 0:
        fail("`{}` does not run:\n{}".format(rustc, verbose.stderr + sysroot.stderr))
    facts = dict([line.split(": ", 1) for line in verbose.stdout.splitlines() if ": " in line])
    sysroot = rctx.path(sysroot.stdout.strip())
    rctx.watch(sysroot.get_child("bin", "rustc"))
    rctx.symlink(sysroot.get_child("lib"), "lib")

    # A distributor may ship the compiler without `rustdoc`, which rules_rust
    # asks every toolchain for.
    suffix = ".exe" if rustc.basename.endswith(".exe") else ""
    for tool in ["cargo", "rustc", "rustdoc"]:
        path = sysroot.get_child("bin", tool + suffix)
        if path.exists:
            rctx.symlink(path, "bin/" + tool + suffix)
        else:
            _stub(rctx, "bin/" + tool, tool, facts["host"])

    # Windows finds the compiler's DLLs beside it.
    if _is_windows(rctx):
        for path in sysroot.get_child("bin").readdir():
            if path.basename.endswith(".dll"):
                rctx.symlink(path, "bin/" + path.basename)

    version, _, channel = facts["release"].partition("-")
    rustlib = sysroot.get_child("lib", "rustlib")
    return struct(
        channel = channel.split(".")[0] or "stable",
        date = facts.get("commit-date"),
        host = facts["host"],
        std = [name for name in TRIPLES if rustlib.get_child(name, "lib").exists],
        version = version,
    )

def _go(rctx, host):
    """Links the root of the environment's Go, and returns whether it has one.

    rules_go reads the version and the platform of every Go it knows, so a
    missing one is laid out with those alone.
    """
    rctx.file("go/BUILD.bazel", "exports_files([\"ROOT\"])\n")
    rctx.file("go/ROOT", "")
    go = _find(rctx, ["GO"], ["go"])
    if go:
        root = rctx.execute([go, "env", "GOROOT"])
        if root.return_code != 0:
            fail("`{}` does not run:\n{}".format(go, root.stderr))
        rctx.watch(go)
        for path in rctx.path(root.stdout.strip()).readdir():
            rctx.symlink(path, "go/" + path.basename)
        return True
    rctx.file("go/VERSION", "go1.0.0\n")
    cpu, system = TRIPLES[host][:2]
    rctx.file("go/pkg/tool/{}_{}/none".format(
        _GO_SYSTEMS.get(system, system),
        _GO_CPUS[cpu],
    ), "")
    return False

def _toolchains_repository_impl(rctx):
    rust = _rustc(rctx)
    if rust.host not in TRIPLES:
        fail("`{}` is not a supported host".format(rust.host))
    has_go = _go(rctx, rust.host)

    # rustc runs the `dsymutil` on `PATH` for a macOS library, whichever
    # system builds it, and LLVM's runs on every host.
    dsymutil = _find(rctx, ["DSYMUTIL"], ["llvm-dsymutil"])
    c_only = [name for name in TRIPLES if not _wrap_cc(rctx, name, rust.host, dsymutil)]

    # `compat.bzl` leaves out what the environment cannot build.
    rctx.file("targets.bzl", "C_ONLY = {}\nHAS_GO = {}\n".format(repr(c_only), has_go))

    if dsymutil:
        rctx.symlink(dsymutil, "tools/dsymutil")
    else:
        _stub(rctx, "tools/dsymutil", "dsymutil", rust.host)

        # The label has no suffix, and a Windows host never runs the tool.
        if _is_windows(rctx):
            rctx.file("tools/dsymutil", "")

    # rustc writes the import libraries of a MinGW target with a `dlltool` it
    # looks for on `PATH`, which an action on a Windows host does not have.
    # `cmd` runs the wrapped linker by a path with backslashes alone.
    dlltool, linker = None, None
    if _is_windows(rctx):
        dlltool, linker = [
            str(rctx.path("cc/{}/{}.bat".format(rust.host, tool))).replace("/", "\\")
            for tool in ["dlltool", "c++"]
        ]

    rctx.file("BUILD.bazel", """\
load("@@//bazel/toolchains:rust.bzl", "env_rust_toolchains")
load("@@//bazel/toolchains:repository.bzl", "constraints")
load(":targets.bzl", "C_ONLY")

exports_files(["tools/dsymutil"])

[
    config_setting(
        name = name,
        constraint_values = constraints(name),
        visibility = ["//visibility:public"],
    )
    for name in C_ONLY
]

env_rust_toolchains(
    name = "rust",
    channel = {channel},
    date = {date},
    dlltool = {dlltool},
    host = {host},
    linker = {linker},
    std = {std},
    version = {version},
)
""".format(
        channel = repr(rust.channel),
        date = repr(rust.date),
        dlltool = repr(dlltool),
        linker = repr(linker),
        host = repr(rust.host),
        std = repr(rust.std),
        version = repr(rust.version),
    ))

toolchains_repository = repository_rule(
    implementation = _toolchains_repository_impl,
    doc = "The compilers of the environment, wrapped as C, C++, Go and Rust toolchains.",
    local = True,
)
