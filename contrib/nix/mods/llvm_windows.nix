# Windows targets, built as MinGW against MSYS2's `mingw64` packages

{
  pkgs,
  llvm,
  ldFor,
  sysrootMingw64,
  ...
}:

let
  # MSYS2's build of the GCC runtime and libstdc++, which uses POSIX threads.
  # The archive also carries GCC itself as a Windows program, which goes.
  gccRuntime = pkgs.stdenvNoCC.mkDerivation {
    pname = "msys2-mingw64-gcc-runtime";
    version = "16.2.0";
    src = pkgs.fetchurl {
      url = "https://repo.msys2.org/mingw/mingw64/mingw-w64-x86_64-gcc-16.2.0-6-any.pkg.tar.zst";
      sha256 = "f9a78b7f257984bc8a2b62d5f93f1af45b03d4b84afaf2eafc7d90c9b8c4568e";
    };
    nativeBuildInputs = [ pkgs.zstd ];
    dontConfigure = true;
    dontBuild = true;
    dontFixup = true;
    unpackPhase = ''
      runHook preUnpack
      mkdir -p "$out"
      tar --zstd -xf "$src" -C "$out" mingw64
      rm -rf "$out/mingw64/bin" "$out/mingw64/libexec" "$out/mingw64/share"
      runHook postUnpack
    '';
    installPhase = "true";
  };

  # clang looks for the system's headers and libraries and for the GCC
  # runtime under one tree.
  sysroot = pkgs.symlinkJoin {
    name = "mingw64-sysroot-with-gcc-runtime";
    paths = [
      sysrootMingw64
      gccRuntime
    ];
  };

  # rustc shells out to <target>-dlltool for the raw-dylib imports windows-sys
  # declares, and looks for that exact name.
  dlltool = pkgs.writeShellScriptBin "x86_64-w64-mingw32-dlltool" ''
    exec ${llvm.llvm}/bin/llvm-dlltool "$@"
  '';
in
{
  triples."x86_64-pc-windows-gnu" = {
    clangTarget = "x86_64-w64-mingw32";

    # clang finds the headers, the libraries and the GCC runtime under the one
    # tree. rustc's windows-gnu spec links -l:libpthread.a by that literal
    # name, which the tree also holds.
    flags = [
      "--sysroot=${sysroot}/mingw64"
      (ldFor "ld.lld")
    ];

    # MSYS2's libstdc++ uses POSIX threads. It and the GCC runtime link
    # statically, so no DLL has to travel with a binary. GCC's driver adds
    # the pthread library libstdc++ needs, and clang does not.
    cxxFlags = [
      "-static-libstdc++"
      "-static-libgcc"
      "-l:libpthread.a"
    ];
  };

  packages = [ dlltool ];

  env = {
    DLLTOOL_x86_64_pc_windows_gnu = "${llvm.llvm}/bin/llvm-dlltool";
    WINDRES_x86_64_pc_windows_gnu = "${llvm.llvm}/bin/llvm-windres";
  };

  resourcePaths = [ ];
}
