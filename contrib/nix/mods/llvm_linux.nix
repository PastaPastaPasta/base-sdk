# Linux targets, built against the glibc and GCC runtime of nixpkgs

{
  pkgs,
  ldFor,
  libStdCxx,
  ...
}:

let
  # glibc splits its outputs, so there isn't a unified tree to hand --sysroot
  # headers are in .dev, crt objects and libraries are in .out. libgcc_s.so
  # is a third output independent of the compiler's libraries.
  target =
    clangTarget: cross:
    let
      d = { inherit clangTarget cross; };
      gccLib = "${cross.stdenv.cc.cc}/lib/gcc/${clangTarget}/${cross.stdenv.cc.cc.version}";
    in
    d
    // {
      flags = [
        "-isystem ${cross.stdenv.cc.libc.dev}/include"
        "-B${cross.stdenv.cc.libc.out}/lib"
        "-B${gccLib}"
        "-L${cross.stdenv.cc.libc.out}/lib"
        "-L${gccLib}"
        "-L${cross.stdenv.cc.cc.libgcc}/lib"
        (ldFor "ld.lld")
      ];
      cxxFlags = libStdCxx d;
    };
in
{
  triples = {
    "aarch64-unknown-linux-gnu" =
      target "aarch64-unknown-linux-gnu" pkgs.pkgsCross.aarch64-multiplatform;
    "x86_64-unknown-linux-gnu" = target "x86_64-unknown-linux-gnu" pkgs.pkgsCross.gnu64;
  };

  packages = [ ];
  env = { };
  resourcePaths = [ ];
}
