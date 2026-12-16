# Windows targets, built as MinGW against the packages of nixpkgs

{
  pkgs,
  ldFor,
  libStdCxx,
  ...
}:

let
  cross = pkgs.pkgsCross.mingwW64;
  d = {
    clangTarget = "x86_64-w64-mingw32";
    inherit cross;
  };
  gccLib = "${cross.stdenv.cc.cc}/lib/gcc/x86_64-w64-mingw32/${cross.stdenv.cc.cc.version}";
in
{
  triples."x86_64-pc-windows-gnu" = d // {
    # MinGW keeps its headers and import libs apart, and libgcc comes from the
    # cross GCC's libraries without its driver ever being invoked. clang emits
    # crt2.o as a bare name, so -B is needed as well as -L.
    flags = [
      "-isystem ${cross.windows.mingw_w64_headers}/include"
      "-B${cross.windows.mingw_w64}/lib"
      "-B${gccLib}"
      "-L${cross.windows.mingw_w64}/lib"
      "-L${gccLib}"
      # rustc's windows-gnu spec links -l:libpthread.a by that literal name,
      # and rust-std ships no self-contained copy of it.
      "-L${cross.windows.pthreads}/lib"
      (ldFor "ld.lld")
    ];

    # libstdc++ here was built with the mcf threading model, not the
    # winpthreads rustc asks for, so it needs mcfgthread's headers and _MCF_*
    # symbols. gcc names the library through its spec file; clang has none,
    # so it is here.
    cxxFlags = libStdCxx d ++ [
      "-isystem ${cross.windows.mcfgthreads.dev}/include"
      "-L${cross.windows.mcfgthreads}/lib"
      "-lmcfgthread"
    ];
  };

  # rustc shells out to <target>-dlltool for the raw-dylib imports windows-sys
  # declares, and looks for that exact name, not llvm-dlltool. Every binary in
  # this package is target-prefixed, so none of it shadows a host tool.
  packages = [ cross.stdenv.cc.bintools.bintools ];

  env = { };
  resourcePaths = [ ];
}
