# Fuzzing recipes for dash-pow, run as `just pow::fuzz::<recipe>`

import '../afl.just'

# The `portable` build has its own software-optimised code paths, so it relies on
# the platform's baseline and fuzzes in a separate ramdisk tree.
x86_64_baseline := "-C target-cpu=x86-64"
aarch64_baseline := "-C target-cpu=generic"
baseline_flags := if arch() == "x86_64" { x86_64_baseline } else if arch() == "aarch64" { aarch64_baseline } else { "" }
portable_ramdisk := ramdisk / "portable"
portable_features := "--features dash-pow/portable"

# AFL++ needs `cargo afl system-config` again after every reboot.
# Fetch sphlib, install cargo-afl and build AFL++
setup: setup_afl
    git -C {{ quote(justfile_directory()) }} submodule update --init third_party/sphlib

# Check every stage against sphlib, natively and as a baseline `portable` build
test:
    git -C {{ quote(justfile_directory()) }} submodule update --init third_party/sphlib
    cargo test --locked -p dash-pow-fuzz
    RUSTFLAGS="" cargo test --locked -p dash-pow-fuzz --features dash-pow/portable

# Fuzz a `target` against sphlib; extra arguments go to `afl-fuzz`
run target *args: (run_afl "pow" "dash-pow-fuzz" target rustflags "" ramdisk args)

# Fuzz the baseline `portable` build of a `target` against sphlib
run_portable target *args: (run_afl "pow" "dash-pow-fuzz" target baseline_flags portable_features portable_ramdisk args)

# Build a `target` for AFL++
build target: (build_afl "dash-pow-fuzz" target rustflags "" ramdisk)

# Build the baseline `portable` build of a `target` for AFL++
build_portable target: (build_afl "dash-pow-fuzz" target baseline_flags portable_features portable_ramdisk)

# Reduce both AFL++ queues of `target` into its corpus, keeping what either build needs
reduce target: (build target) (build_portable target) (reduce_from "pow" target ramdisk portable_ramdisk)
