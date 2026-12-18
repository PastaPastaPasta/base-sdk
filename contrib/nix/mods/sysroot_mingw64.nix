# MinGW-w64 headers, import libraries and winpthreads from MSYS2's `mingw64`

{ pkgs }:

let
  # MSYS2 drops packages after about two years, so these pins need a mirror
  # before then.
  package =
    file: sha256:
    pkgs.fetchurl {
      url = "https://repo.msys2.org/mingw/mingw64/mingw-w64-x86_64-${file}-any.pkg.tar.zst";
      inherit sha256;
    };
in
# Binaries link msvcrt. The tree holds target binaries, which the fixup phase
# would treat as the host's own.
pkgs.stdenvNoCC.mkDerivation {
  pname = "msys2-mingw64-sysroot";
  version = "14.0.0";
  srcs = [
    (package "crt-14.0.0.r495.g63ebe6cdb-1" "2a304ce7b1200dd7441af8ae38d978cead7c9ac620ed220913d4072502cf3a1e")
    (package "headers-14.0.0.r495.g63ebe6cdb-1" "c8cffc339349a50978c0d3fd6d49e33e377165f20d7f360c999cc1622dde4626")
    (package "winpthreads-14.0.0.r495.g63ebe6cdb-1" "8162e51d99590742dc26638a20e92f870f9b010e1ab29efad78991b84bf8ed2b")
  ];
  nativeBuildInputs = [ pkgs.zstd ];
  dontConfigure = true;
  dontBuild = true;
  dontFixup = true;
  unpackPhase = ''
    runHook preUnpack
    mkdir -p "$out"
    for src in $srcs; do
      tar --zstd -xf "$src" -C "$out" mingw64
    done
    rm -rf "$out/mingw64/bin" "$out/mingw64/libexec" "$out/mingw64/share"
    runHook postUnpack
  '';
  installPhase = "true";
}
