# Recipes for the dash-pkc C++ bindings, run as `just pkc::ffi::cxx::<recipe>`

# Build the C++ library and its tests with Bazel
[positional-arguments]
zbuild *args:
    bazel build "$@" //pkgs/pkc/ffi/cxx/...

# Run the tests of the C++ bindings with Bazel
[positional-arguments]
ztest *args:
    bazel test "$@" //pkgs/pkc/ffi/cxx/...

# Install the C and C++ libraries and headers in `prefix`
[positional-arguments]
install prefix *args:
    shift && bazel run -c opt "$@" //pkgs/pkc/ffi/cxx:dashpkc++.install -- --destdir={{ quote(join(invocation_directory(), prefix)) }}
