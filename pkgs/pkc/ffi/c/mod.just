# Recipes for the dash-pkc C bindings, run as `just pkc::ffi::c::<recipe>`

# Build static and shared libraries with Bazel
[positional-arguments]
zbuild *args:
    bazel build "$@" //pkgs/pkc/ffi/...

# Run the C and C++ tests of the bindings with Bazel
[positional-arguments]
ztest *args:
    bazel test "$@" //pkgs/pkc/ffi/c/...

# Install the libraries and headers in `prefix`, with the pkg-config definition on Unix
[positional-arguments]
install prefix *args:
    shift && bazel run -c opt "$@" //pkgs/pkc/ffi/c:dashpkc.install -- --destdir={{ quote(join(invocation_directory(), prefix)) }}

# Install the static library and headers in `prefix`, with the pkg-config definition on Unix
[positional-arguments]
install_static prefix *args:
    shift && bazel run -c opt --//bazel:static "$@" //pkgs/pkc/ffi/c:dashpkc.install -- --destdir={{ quote(join(invocation_directory(), prefix)) }}
