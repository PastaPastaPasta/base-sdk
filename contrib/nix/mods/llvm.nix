# LLVM C(++) drivers and tools for every system a build runs on or targets

{
  pkgs,
  lib,
  llvm,
}:

let
  # --ld-path names lld directly, where -fuse-ld=lld would find the nixpkgs
  # bintools wrapper on PATH. Mach-O needs ld64.
  ldFor = flavour: "--ld-path=${llvm.lld}/bin/${flavour}";

  # libstdc++ comes from the cross GCC rather than from the sysroot
  libStdCxx =
    d:
    let
      cc = d.cross.stdenv.cc.cc;
      inc = "${cc}/include/c++/${cc.version}";
    in
    [
      "-isystem ${inc}"
      "-isystem ${inc}/${d.clangTarget}"
      "-L${cc}/${d.clangTarget}/lib"
    ];

  # What each system offers a program to talk to it, apart from the
  # compiler, its runtime and its tools.
  sdks = {
    sysrootGlibc = import ./sysroot_glibc.nix { inherit pkgs; };
    sysrootXcode = import ./sysroot_xcode.nix { inherit pkgs; };
  };

  systems =
    map
      (
        file:
        import file (
          {
            inherit
              pkgs
              lib
              llvm
              ldFor
              libStdCxx
              ;
          }
          // sdks
        )
      )
      [
        ./llvm_darwin.nix
        ./llvm_linux.nix
        ./llvm_windows.nix
        ./llvm_wasm.nix
      ];

  # The system that defines each triple.
  owners = lib.foldl' (a: s: a // lib.mapAttrs (_: _: s) s.triples) { } systems;
  ownerOf = t: owners.${t} or (throw "llvm.nix knows no C toolchain for ${t}");

  # clang -print-resource-dir names the main output, but the builtin headers
  # are split into .lib, so the flag has to be passed explicitly.
  resourceDir = pkgs.symlinkJoin {
    name = "clang-resource-dir";
    paths = [ llvm.clang-unwrapped.lib ] ++ lib.concatMap (s: s.resourcePaths) systems;
  };

  # A driver per target and language. The cc-wrapper is bypassed, as it reads
  # its flags from the shell, and a caller with an empty environment has to
  # compile as the shell does. C_INCLUDE_PATH and CPLUS_INCLUDE_PATH are unset
  # because the host's include paths would otherwise leak into a cross compile.
  # A compile step leaves the linker flags unused, which cgo's -Werror would
  # otherwise refuse.
  driver =
    name: bin: d: extra:
    pkgs.writeShellScriptBin name ''
      exec env -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH \
        ${llvm.clang-unwrapped}/bin/${bin} \
        --target=${d.clangTarget} \
        -resource-dir=${resourceDir}/lib/clang/${lib.versions.major llvm.clang-unwrapped.version} \
        -Wno-unused-command-line-argument \
        ${lib.concatStringsSep " \\\n        " (extra ++ d.flags)} \
        "$@"
    '';

  # `cc-rs` and `cargo` spell the same target differently.
  ccKey = t: builtins.replaceStrings [ "-" ] [ "_" ] t;
  cargoKey = t: lib.toUpper (ccKey t);

  hostTriple = pkgs.stdenv.hostPlatform.rust.rustcTarget;
  ar = "${llvm.bintools-unwrapped}/bin/llvm-ar";

  wire =
    t:
    let
      d = (ownerOf t).triples.${t};
      cOnly = d.cOnly or false;
      cc = driver "${t}-cc" "clang" d [ ];
      cxx = driver "${t}-c++" "clang++" d d.cxxFlags;
      ccPath = "${cc}/bin/${t}-cc";
      cxxPath = "${cxx}/bin/${t}-c++";
      # Programs for a Linux host link libraries from Nix, which ask for a
      # newer glibc than the sysroot's, so the stdenv's compiler builds them.
      stdenvLinks = t == hostTriple && pkgs.stdenv.hostPlatform.isLinux;
    in
    {
      packages = [ cc ] ++ lib.optional (!cOnly) cxx;
      env = {
        "CC_${ccKey t}" = ccPath;
        "AR_${ccKey t}" = ar;
        "STRIP_${ccKey t}" = "${llvm.llvm}/bin/llvm-strip";
      }
      // lib.optionalAttrs (!cOnly) { "CXX_${ccKey t}" = cxxPath; }
      // lib.optionalAttrs (!cOnly && !stdenvLinks) { "CARGO_TARGET_${cargoKey t}_LINKER" = ccPath; };

      # A macOS host's driver is also the default compiler. The stdenv's own
      # setup exports these names, so the hook sets them after it.
      shellHook = lib.optionalString (t == hostTriple && !stdenvLinks) ''
        export CC=${ccPath} CXX=${cxxPath} AR=${ar}
      '';
    };
in
{
  # Adding clang to packages would not displace the cc-wrapper the default
  # stdenv puts on PATH, so the shell is built against this stdenv instead.
  compiler = {
    stdenv = pkgs.overrideCC pkgs.stdenv llvm.clang;
    packages = [
      llvm.bintools
      pkgs.doxygen
    ];
  };

  # Triples with a C and a C++ driver, which a build may run on or target.
  # attrNames does not force the values, so listing targets is cheap even
  # though some entries reach for a pkgsCross set.
  knownTargets = lib.attrNames (lib.filterAttrs (t: s: !(s.triples.${t}.cOnly or false)) owners);

  forTargets =
    targets:
    let
      wired = map wire targets;
      used = lib.unique (map ownerOf targets);
    in
    {
      packages = lib.concatMap (w: w.packages) wired ++ lib.concatMap (s: s.packages) used;
      env =
        # rustc runs the `dsymutil` on PATH for a macOS library, whichever
        # system builds it, and Bazel hands it this one.
        {
          DSYMUTIL = "${llvm.llvm}/bin/dsymutil";
        }
        // lib.foldl' (a: s: a // s.env) { } used
        // lib.foldl' (a: w: a // w.env) { } wired;
      shellHook = lib.concatMapStrings (w: w.shellHook) wired;
    };
}
