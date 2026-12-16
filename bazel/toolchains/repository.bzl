"""Finds the `rustc` of the environment and links its sysroot for the toolchains.

`rust.bzl` turns what the repository rule links into registered
toolchains.
"""

load("//bazel/rust:workspace.bzl", "TRIPLES")

def constraints(name):
    """Returns the constraints a platform of the triple `name` meets."""
    cpu, os = TRIPLES[name]
    return ["@platforms//cpu:" + cpu, "@platforms//os:" + os]

def _getenv(rctx, names):
    """Returns the first non-empty variable among `names`."""
    for name in names:
        value = rctx.getenv(name, "").strip()
        if value:
            return value
    return None

def _find(rctx, names, programs):
    """Returns the tool a variable names, or the first of `programs` on `PATH`."""
    value = _getenv(rctx, names)
    for program in ([value] if value else programs):
        path = rctx.path(program) if program.startswith("/") else rctx.which(program)
        if path and path.exists:
            return path
    if value:
        fail("`{}` names `{}`, which does not exist".format(names[0], value))
    return None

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
    for directory in ["bin", "lib"]:
        rctx.symlink(sysroot.get_child(directory), directory)

    version, _, channel = facts["release"].partition("-")
    rustlib = sysroot.get_child("lib", "rustlib")
    return struct(
        channel = channel.split(".")[0] or "stable",
        date = facts.get("commit-date"),
        host = facts["host"],
        std = [name for name in TRIPLES if rustlib.get_child(name, "lib").exists],
        version = version,
    )

def _toolchains_repository_impl(rctx):
    rust = _rustc(rctx)
    if rust.host not in TRIPLES:
        fail("`{}` is not a supported host".format(rust.host))
    rctx.file("BUILD.bazel", """\
load("@@//bazel/toolchains:rust.bzl", "env_rust_toolchains")

env_rust_toolchains(
    name = "rust",
    channel = {channel},
    date = {date},
    host = {host},
    std = {std},
    version = {version},
)
""".format(
        channel = repr(rust.channel),
        date = repr(rust.date),
        host = repr(rust.host),
        std = repr(rust.std),
        version = repr(rust.version),
    ))

toolchains_repository = repository_rule(
    implementation = _toolchains_repository_impl,
    doc = "The `rustc` of the environment, wrapped as Rust toolchains.",
    local = True,
)
