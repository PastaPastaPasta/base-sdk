# Linux targets, built against glibc with Debian's GCC runtime

{
  pkgs,
  ldFor,
  sysrootGlibc,
  ...
}:

let
  # Debian's GCC 10 runtime and libstdc++, a shared library there, from the
  # archive the glibc sysroot leaves them out of.
  gccRuntime =
    arch:
    pkgs.stdenvNoCC.mkDerivation {
      pname = "debian-bullseye-gcc-runtime";
      version = "10";
      inherit (sysrootGlibc.${arch}) src;
      dontConfigure = true;
      dontBuild = true;
      dontFixup = true;
      unpackPhase = ''
        runHook preUnpack
        mkdir -p "$out"
        tar --xz -xf "$src" -C "$out" --wildcards \
          '*/c++/*' '*/lib/gcc/*' '*libstdc++*' '*libgcc_s*'
        runHook postUnpack
      '';
      installPhase = "true";
    };

  # clang looks for the system's headers and libraries and for the GCC
  # runtime under one tree.
  sysroot =
    arch:
    pkgs.symlinkJoin {
      name = "glibc-sysroot-with-gcc-runtime";
      paths = [
        sysrootGlibc.${arch}
        (gccRuntime arch)
      ];
    };

  # An artifact asks for no glibc newer than the sysroot's. nixpkgs builds a
  # clang that leaves the loader of a program to its wrapper, so it is named.
  target = clangTarget: arch: loader: {
    inherit clangTarget;
    flags = [
      "--sysroot=${sysroot arch}"
      (ldFor "ld.lld")
      "-Wl,--dynamic-linker=${loader}"
    ];
    cxxFlags = [ ];
  };
in
{
  triples = {
    "aarch64-unknown-linux-gnu" =
      target "aarch64-unknown-linux-gnu" "aarch64"
        "/lib/ld-linux-aarch64.so.1";
    "x86_64-unknown-linux-gnu" =
      target "x86_64-unknown-linux-gnu" "x86_64"
        "/lib64/ld-linux-x86-64.so.2";
  };

  packages = [ ];
  env = { };
  resourcePaths = [ ];
}
