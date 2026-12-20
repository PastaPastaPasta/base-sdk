# glibc and Linux headers from Debian bullseye, in Chromium's sysroots or its own packages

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

  # The headers of the same glibc for the architectures Chromium has no
  # sysroot of, from Debian's cross compilers. A static library needs no more.
  headers =
    {
      arch,
      gnu,
      pool,
      glibcSha256,
      linuxSha256,
    }:
    pkgs.stdenvNoCC.mkDerivation {
      pname = "debian-bullseye-glibc-headers";
      version = "2.31";
      srcs = [
        (pkgs.fetchurl {
          url = "https://deb.debian.org/debian/pool/main/c/${pool}/libc6-dev-${arch}-cross_2.31-9cross4_all.deb";
          sha256 = glibcSha256;
        })
        (pkgs.fetchurl {
          url = "https://deb.debian.org/debian/pool/main/c/${pool}/linux-libc-dev-${arch}-cross_5.10.13-1cross4_all.deb";
          sha256 = linuxSha256;
        })
      ];
      nativeBuildInputs = [ pkgs.dpkg ];
      dontConfigure = true;
      dontBuild = true;
      dontFixup = true;
      unpackPhase = ''
        runHook preUnpack
        for src in $srcs; do
          dpkg-deb -x "$src" tree
        done
        runHook postUnpack
      '';
      installPhase = ''
        runHook preInstall
        mkdir -p "$out/usr"
        cp -R "tree/usr/${gnu}/include" "$out/usr/include"
        runHook postInstall
      '';
    };
in
{
  aarch64 = sysroot "278c36fe3a785d7f89fbe3f46956899a3bd49fe665f68dc667d6f626a951fcd6";
  armv7 = headers {
    arch = "armhf";
    gnu = "arm-linux-gnueabihf";
    pool = "cross-toolchain-base";
    glibcSha256 = "d4131c12320cea918d4c16860cfb5d227182189bfed0faf8ff1bf07f3dda17fe";
    linuxSha256 = "3b042ac678796b1446b19da7991859c0cf3035335186ddae3929805864c95b58";
  };
  powerpc64 = headers {
    arch = "ppc64";
    gnu = "powerpc64-linux-gnu";
    pool = "cross-toolchain-base-ports";
    glibcSha256 = "acb642a9d24eb92ff75f31d34b99628bdf9c9b234783909d51b3b95c9243587b";
    linuxSha256 = "41ef10531b91b52f5db9e561ab1cf03ff046103981232305909d38f86fb075a7";
  };
  riscv64 = headers {
    arch = "riscv64";
    gnu = "riscv64-linux-gnu";
    pool = "cross-toolchain-base-ports";
    glibcSha256 = "9339865b634f97732207666d5ff4a4bd9cb062930f91b81e65512360e24d6d9d";
    linuxSha256 = "4645b993d35576e745f7972131df5b8dc5445f3e4e7ffcb5af316b0edd310af0";
  };
  x86_64 = sysroot "f851add76bdae472fb6c94b4f920bc4a132d85ac607951391297f636af7e934e";
}
