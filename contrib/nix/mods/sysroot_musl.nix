# musl and its headers from Alpine's `musl-dev` packages

{ pkgs }:

let
  # musl 1.2.5, the oldest release a supported Alpine still ships, as the
  # static C library alone. An apk is a gzipped tar with a signature and
  # metadata ahead of the files. The tree holds target binaries, which the
  # fixup phase would treat as the host's own.
  sysroot =
    arch: sha256:
    pkgs.stdenvNoCC.mkDerivation {
      pname = "alpine-musl-sysroot";
      version = "1.2.5-r13";
      src = pkgs.fetchurl {
        url = "https://dl-cdn.alpinelinux.org/alpine/v3.22/main/${arch}/musl-dev-1.2.5-r13.apk";
        inherit sha256;
      };
      dontConfigure = true;
      dontBuild = true;
      dontFixup = true;
      unpackPhase = ''
        runHook preUnpack
        mkdir -p "$out"
        tar --gzip -xf "$src" -C "$out" --warning=no-unknown-keyword usr
        runHook postUnpack
      '';
      installPhase = "true";
    };
in
{
  aarch64 = sysroot "aarch64" "9d100736f645f15c01da723c9bafd8a843ae847ef4334aa4c0f53405dcfa4dff";
  x86_64 = sysroot "x86_64" "2ca496dd68c0b340b50cf9940bc2f3312eac8b56ec2d3284a621be6f0c09ffb1";
}
