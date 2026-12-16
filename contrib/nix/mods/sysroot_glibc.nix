# glibc and Linux headers from Chromium's Debian bullseye sysroots

{ pkgs }:

let
  # glibc 2.31 and Linux 6.1 UAPI headers. The archive also carries the
  # distribution's GCC runtime and libstdc++, which `llvm_linux.nix` takes
  # from `src`, and its storage names an archive by its sha256. The tree holds
  # target binaries, which the fixup phase would treat as the host's own.
  sysroot =
    sha256:
    pkgs.stdenvNoCC.mkDerivation {
      pname = "debian-bullseye-glibc-sysroot";
      version = "2.31";
      src = pkgs.fetchurl {
        name = "debian-bullseye-sysroot.tar.xz";
        url = "https://commondatastorage.googleapis.com/chrome-linux-sysroot/${sha256}";
        inherit sha256;
      };
      dontConfigure = true;
      dontBuild = true;
      dontFixup = true;
      unpackPhase = ''
        runHook preUnpack
        mkdir -p "$out"
        tar --xz -xf "$src" -C "$out" --wildcards \
          --exclude='*/c++' --exclude='*/lib/gcc' --exclude='*libstdc++*' --exclude='*libgcc_s*'
        runHook postUnpack
      '';
      installPhase = "true";
    };
in
{
  aarch64 = sysroot "278c36fe3a785d7f89fbe3f46956899a3bd49fe665f68dc667d6f626a951fcd6";
  x86_64 = sysroot "f851add76bdae472fb6c94b4f920bc4a132d85ac607951391297f636af7e934e";
}
