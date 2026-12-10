# Recipes for the dash-pkc Go bindings, run as `just pkc::ffi::go::<recipe>`

# Go and golangci-lint otherwise cache in the user's home.
export GOPATH := justfile_directory() + "/.cache/go"
export GOMODCACHE := justfile_directory() + "/.cache/go/mod"
export GOCACHE := justfile_directory() + "/.cache/go/build"
export GOFLAGS := "-modcacherw"
export GOLANGCI_LINT_CACHE := justfile_directory() + "/.cache/golangci-lint"

# Build static library with cargo and build the bindings against it
build:
    cargo build -p dash-pkc-ffi --release --features full
    go build ./...

# Lint bindings against pinned golangci-lint
lint:
    go tool -modfile={{ justfile_directory() }}/maint/go/go.mod golangci-lint run --config={{ justfile_directory() }}/maint/.golangci.yml ./...

# Run specs against the static library
test *args: build
    go test {{ args }} ./...
