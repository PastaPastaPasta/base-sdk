# Common logic shared between development shells

{
  pkgs,
  lib,
  inputs,
  llvm,
  root,
}:

let
  # Target platform for web demos bundled with documentation.
  commonTargets = [ "wasm32-unknown-unknown" ];

  cxx = import ../mods/llvm.nix { inherit pkgs lib llvm; };

  fhs = import ../mods/fhs.nix { inherit pkgs lib; };

  pythonWith =
    extras:
    import ../mods/python.nix {
      inherit pkgs lib extras;
      inherit (inputs) uv2nix pyproject-nix pyproject-build-systems;
      workspaceRoot = root;
      # Must match `project.requires-python` in pyproject.toml, effective floor.
      python = pkgs.python311;
    };

  rsComponents = (lib.importTOML (root + "/rust-toolchain.toml")).toolchain.components;

  hostTriple = pkgs.stdenv.hostPlatform.rust.rustcTarget;
  sameOs = t: lib.hasInfix (if pkgs.stdenv.hostPlatform.isDarwin then "apple-darwin" else "linux") t;
  crossTargets = lib.filter (t: t != hostTriple && sameOs t) cxx.knownTargets;

  # Everything else the table knows, which needs a sysroot of its own.
  foreignTargets = lib.filter (t: t != hostTriple && !sameOs t) cxx.knownTargets;

  # rust-overlay propagates a C compiler wrapper with every toolchain, which
  # would take precedence over `llvm.nix`'s definitions. We strip it here so that
  # every shell reaching for a toolchain respects our definitions.
  bare =
    toolchain:
    toolchain.overrideAttrs (_: {
      propagatedBuildInputs = [ ];
      depsHostHostPropagated = [ ];
      depsTargetTargetPropagated = [ ];
    });

  rustWith =
    targets:
    import ../mods/rust.nix {
      inherit lib;
      default = "stable";
      # `rustfmt.toml` sets options only a nightly rustfmt reads, so this one
      # formats while the stable toolchain builds.
      rustfmt = pkgs.rust-bin.nightly."2026-02-24".rustfmt;
      toolchains = {
        stable = bare (
          (pkgs.rust-bin.fromRustupToolchainFile (root + "/rust-toolchain.toml")).override {
            inherit targets;
          }
        );
        # Must match `workspace.package.rust-version` in root Cargo.toml.
        msrv = bare (pkgs.rust-bin.stable."1.89.0".minimal.override { extensions = rsComponents; });
      };
    };

  # Folds modules into mkShell arguments. Conflicting variables or stdenvs
  # will throw instead of allowing order-sensitive assignment.
  compose =
    mods:
    let
      named = m: m._name or "<unnamed>";
      envs = map (m: m.env or { }) mods;
      names = lib.concatMap lib.attrNames envs;
      clashes = lib.unique (lib.filter (n: lib.count (m: m == n) names > 1) names);
      chosen = lib.filter (m: (m.stdenv or null) != null) mods;
      mkShell =
        if chosen == [ ] then
          pkgs.mkShell
        else if lib.length chosen == 1 then
          pkgs.mkShell.override { stdenv = (lib.head chosen).stdenv; }
        else
          throw "stdenv redefined: ${lib.concatMapStringsSep ", " named chosen}";
    in
    if clashes != [ ] then
      throw "variables redefined: ${lib.concatStringsSep ", " clashes}"
    else
      mkShell (
        {
          packages = lib.concatMap (m: m.packages or [ ]) mods;
          shellHook = lib.concatStringsSep "\n" (lib.filter (h: h != "") (map (m: m.shellHook or "") mods));
        }
        // lib.foldl' (a: b: a // b) { } envs
      );
in
{
  inherit compose;

  # The modules of *shell* other than those named in *names*, which a shell
  # replaces with modules of its own.
  without = names: shell: lib.filter (m: !(lib.elem m._name names)) shell;

  mods = lib.mapAttrs (name: m: m // { _name = name; }) {
    bazel = import ../mods/bazel.nix { inherit pkgs; };
    codeql = import ../mods/codeql.nix { inherit pkgs fhs; };
    corpora = import ../mods/corpora.nix { inherit pkgs; };
    cxx = cxx.compiler;
    inherit fhs;
    interactive = import ../mods/interactive.nix { inherit pkgs lib; };
    # Bazel builds for the host with a driver of its own in every shell.
    llvm = cxx.forTargets ([ hostTriple ] ++ commonTargets);
    llvmCross = cxx.forTargets ([ hostTriple ] ++ commonTargets ++ crossTargets ++ foreignTargets);
    nixpkgs = import ../mods/nixpkgs.nix { inherit pkgs llvm; };
    python = pythonWith [ "lib" ];
    pythonCorpora = pythonWith [
      "corpora"
      "lib"
    ];
    rust = rustWith commonTargets;
    rustCross = rustWith (commonTargets ++ crossTargets ++ foreignTargets);
  };
}
