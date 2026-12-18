# Recipes for the dash-pow C bindings, run as `just pow::ffi::c::<recipe>`

# Build static and shared libraries with Bazel
zbuild *args:
    bazel build {{ args }} //pkgs/pow/ffi/...

# Run the C and C++ tests of the bindings with Bazel
ztest *args:
    bazel test {{ args }} //pkgs/pow/ffi/c/...

# Install the libraries and headers in `prefix`, with the pkg-config definition on Unix
install prefix *args:
    bazel run -c opt {{ args }} //pkgs/pow/ffi/c:dashpow.install -- --destdir={{ quote(join(invocation_directory(), prefix)) }}
