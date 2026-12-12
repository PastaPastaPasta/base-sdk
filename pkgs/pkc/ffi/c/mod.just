# Recipes for the dash-pkc C bindings, run as `just pkc::ffi::c::<recipe>`

# Build static and shared libraries with Bazel
zbuild *args:
    bazel build {{ args }} //pkgs/pkc/ffi/...

# Run the C and C++ tests of the bindings with Bazel
ztest *args:
    bazel test {{ args }} //pkgs/pkc/ffi/c/...

# Install the libraries and headers in `prefix`, with the pkg-config definition on Unix
install prefix *args:
    bazel run -c opt {{ args }} //pkgs/pkc/ffi/c:dashpkc.install -- --destdir={{ quote(join(invocation_directory(), prefix)) }}

# Install the static library and headers in `prefix`, with the pkg-config definition on Unix
install_static prefix *args:
    bazel run -c opt --//bazel:static {{ args }} //pkgs/pkc/ffi/c:dashpkc.install -- --destdir={{ quote(join(invocation_directory(), prefix)) }}
