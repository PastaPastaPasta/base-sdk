# macOS targets, built against the SDK extracted from Xcode

{
  pkgs,
  lib,
  llvm,
  ldFor,
  sysrootXcode,
  ...
}:

let
  # nixpkgs builds compiler-rt for the host alone, while conda-forge's
  # universal archives serve macOS targets from any host.
  compilerRt = pkgs.stdenvNoCC.mkDerivation {
    pname = "macos-compiler-rt";
    version = "20.1.3";

    src = pkgs.fetchurl {
      url = "https://conda.anaconda.org/conda-forge/noarch/compiler-rt_osx-64-20.1.3-hc6f8467_0.conda";
      hash = "sha256-DNAy1cTVF7Toej8nY599YWBlvrtLhwtXbb4+LW2Lyzc=";
    };

    nativeBuildInputs = [
      pkgs.unzip
      pkgs.zstd
    ];

    # A `.conda` package is a zip holding the payload as a zstd tarball.
    unpackPhase = ''
      runHook preUnpack
      unzip -q "$src" 'pkg-*.tar.zst'
      mkdir payload
      tar --zstd -xf pkg-*.tar.zst -C payload
      runHook postUnpack
    '';

    dontConfigure = true;
    dontBuild = true;

    installPhase = ''
      runHook preInstall
      mkdir -p "$out"
      cp -a payload/lib "$out/"
      runHook postInstall
    '';

    # The fixup phase would treat target Mach-O archives as host binaries.
    dontFixup = true;

    meta.license = llvm.compiler-rt.meta.license;
  };

  flags = [
    "-isysroot ${sysrootXcode.sysroot}"
    "-nostdlibinc"
    "-iwithsysroot/usr/include"
    "-iframeworkwithsysroot/System/Library/Frameworks"
    "-mmacos-version-min=${sysrootXcode.minVersion}"
    (ldFor "ld64.lld")
  ]
  ++ lib.optionals (!pkgs.stdenv.hostPlatform.isDarwin) [
    "-mlinker-version=${sysrootXcode.linkerVersion}"
    "-Wl,-no_adhoc_codesign"
  ];

  target = clangTarget: {
    inherit clangTarget flags;

    # libc++ is part of the SDK, which carries its headers and its link stub.
    # These precede the C headers, since libc++ resolves its own <stddef.h>
    # first and errors out if it cannot.
    cxxFlags = [ "-iwithsysroot/usr/include/c++/v1" ];
  };
in
{
  triples = {
    "aarch64-apple-darwin" = target "arm64-apple-darwin";
    "x86_64-apple-darwin" = target "x86_64-apple-darwin";
  };

  packages = [ ];

  # `rustc` asks `xcrun` for the SDK and picks its own deployment target, so
  # both are set shell-wide rather than per target. A native macOS build has to
  # resolve against the same pinned SDK as a cross target.
  env = {
    MACOS_SDK_VERSION = sysrootXcode.sdkVersion;
    MACOSX_DEPLOYMENT_TARGET = sysrootXcode.minVersion;
    SDKROOT = sysrootXcode.sysroot;
  };

  resourcePaths = [ compilerRt ];
}
