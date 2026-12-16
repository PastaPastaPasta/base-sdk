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

  # A driver per target and language. C_INCLUDE_PATH and CPLUS_INCLUDE_PATH
  # are unset because the host's include paths would otherwise leak into a
  # cross compile.
  driver =
    name: bin: d: extra:
    pkgs.writeShellScriptBin name ''
      exec env -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH \
        ${llvm.clang-unwrapped}/bin/${bin} \
        --target=${d.clangTarget} \
        -resource-dir=${resourceDir}/lib/clang/${lib.versions.major llvm.clang-unwrapped.version} \
        ${lib.concatStringsSep " \\\n        " (extra ++ d.flags)} \
        "$@"
    '';

  # `cc-rs` and `cargo` spell the same target differently.
  ccKey = t: builtins.replaceStrings [ "-" ] [ "_" ] t;
  cargoKey = t: lib.toUpper (ccKey t);

  wire =
    t:
    let
      d = (ownerOf t).triples.${t};
      cOnly = d.cOnly or false;
      cc = driver "${t}-cc" "clang" d [ ];
      cxx = driver "${t}-c++" "clang++" d d.cxxFlags;
    in
    {
      packages = [ cc ] ++ lib.optional (!cOnly) cxx;
      env = {
        "CC_${ccKey t}" = "${cc}/bin/${t}-cc";
        "AR_${ccKey t}" = "${llvm.bintools-unwrapped}/bin/llvm-ar";
      }
      // lib.optionalAttrs (!cOnly) {
        "CXX_${ccKey t}" = "${cxx}/bin/${t}-c++";
        "CARGO_TARGET_${cargoKey t}_LINKER" = "${cc}/bin/${t}-cc";
      };
    };

  hostDarwin = pkgs.stdenv.hostPlatform.isDarwin;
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
    # A native macOS build resolves against the pinned SDK in every shell.
    env = lib.optionalAttrs hostDarwin (ownerOf "aarch64-apple-darwin").env;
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
        # A macOS host takes the SDK from `compiler` already.
        lib.optionalAttrs (!hostDarwin) (lib.foldl' (a: s: a // s.env) { } used)
        // lib.foldl' (a: w: a // w.env) { } wired;
    };
}
