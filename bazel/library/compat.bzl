"""What a target asks of its platform, for `target_compatible_with`."""

load("@toolchains//:targets.bzl", "C_ONLY", "HAS_GO")

# Some targets get the static library alone, with no shared library and no
# test program.
LINKED = select({
    "//bazel:static_only": ["@platforms//:incompatible"],
    "//conditions:default": [],
})

# The environment has no C++ compiler for some targets.
CXX = select({
    "@toolchains//:" + triple: ["@platforms//:incompatible"]
    for triple in C_ONLY
} | {"//conditions:default": []})

GO = [] if HAS_GO else ["@platforms//:incompatible"]

# The installers run on Python, which Bazel lacks for some targets.
INSTALLED = select({
    "//bazel:no_python": ["@platforms//:incompatible"],
    "//conditions:default": [],
})
