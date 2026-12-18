# Recipes for the dash-pkc Go bindings, run as `just pkc::ffi::go::<recipe>`

root := justfile_directory()

# The bindings link the installed static library through pkg-config, as a
# consumer of the module does.
prefix := root + "/target/prefix/pkc"
export PKG_CONFIG_PATH := prefix + "/lib/pkgconfig"

# Windows has no pkg-config, so the flags name the installed prefix directly.
export CGO_CFLAGS := if os() == "windows" { "-I" + prefix + "/include" } else { env("CGO_CFLAGS", "") }
export CGO_LDFLAGS := if os() == "windows" { prefix + "/lib/libdashpkc.a" } else { env("CGO_LDFLAGS", "") }

# Build the bindings and their tests with Bazel
[positional-arguments]
zbuild *args:
    bazel build "$@" //pkgs/pkc/ffi/go/...

# Run the tests of the bindings with Bazel
[positional-arguments]
ztest *args:
    bazel test "$@" //pkgs/pkc/ffi/go/...

# Install the bindings in `directory`, as a Go module that holds the library it links
[positional-arguments]
install directory *args:
    shift && bazel run -c opt "$@" //pkgs/pkc/ffi/go/pkgs/bls12:bls12.install -- --destdir={{ quote(join(invocation_directory(), directory)) }}

# Install the portable static library with Bazel and build the bindings against it
[positional-arguments]
build *args:
    bazel run -c opt --//bazel:portable --//bazel:static "$@" //pkgs/pkc/ffi/c:dashpkc.install -- --destdir={{ quote(prefix) }}
    go build ./...

# Lint bindings against pinned golangci-lint
[unix]
lint: build
    "$(go -C {{ root }}/maint/go tool -n golangci-lint)" run --config={{ root }}/maint/.golangci.yml ./...

[windows]
lint: build
    & (go -C {{ quote(root / "maint" / "go") }} tool -n golangci-lint) run --config={{ quote(root / "maint" / ".golangci.yml") }} ./...

# Run specs against the static library
[positional-arguments]
test *args: build
    go test "$@" ./...
