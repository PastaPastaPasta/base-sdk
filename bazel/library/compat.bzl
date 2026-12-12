"""What a target asks of its platform, for `target_compatible_with`."""

# Some targets get the static library alone, with no shared library and no
# test program.
LINKED = select({
    "//bazel:static_only": ["@platforms//:incompatible"],
    "//conditions:default": [],
})

# The installers run on Python, which Bazel lacks for some targets.
INSTALLED = select({
    "//bazel:no_python": ["@platforms//:incompatible"],
    "//conditions:default": [],
})
