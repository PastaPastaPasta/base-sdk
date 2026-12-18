# Recipes for the dash-pow C bindings, run as `just pow::ffi::c::<recipe>`

# Build static and shared libraries with Bazel
[positional-arguments]
zbuild *args:
    bazel build "$@" //pkgs/pow/ffi/...

# Run the C and C++ tests of the bindings with Bazel
[positional-arguments]
ztest *args:
    bazel test "$@" //pkgs/pow/ffi/c/...

# Install the libraries and headers in `prefix`, with the pkg-config definition on Unix
[positional-arguments]
install prefix *args:
    shift && bazel run -c opt "$@" //pkgs/pow/ffi/c:dashpow.install -- --destdir={{ quote(join(invocation_directory(), prefix)) }}
