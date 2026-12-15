# Packages sourced from PyPI against lockfile imported with uv2nix

{
  pkgs,
  lib,
  uv2nix,
  pyproject-nix,
  pyproject-build-systems,
  workspaceRoot,
  python,
  extras,
}:

let
  workspace = uv2nix.lib.workspace.loadWorkspace { inherit workspaceRoot; };

  # Prefer binary distributions (i.e. wheels) when we can, saves us some build
  # complexity.
  overlay = workspace.mkPyprojectOverlay { sourcePreference = "wheel"; };

  overrides = final: prev: {
    # rjsmin doesn't publish wheels for macOS. uv.lock does not track build
    # dependencies (see astral-sh/uv#5190), so we manually define 'setuptools'.
    rjsmin = prev.rjsmin.overrideAttrs (old: {
      nativeBuildInputs =
        (old.nativeBuildInputs or [ ]) ++ final.resolveBuildSystem { setuptools = [ ]; };
    });

    # memory-allocator doesn't publish wheels for ARM64 Linux, and its sdist
    # builds with 'setuptools' and 'cython' (see rjsmin).
    memory-allocator = prev.memory-allocator.overrideAttrs (old: {
      nativeBuildInputs =
        (old.nativeBuildInputs or [ ])
        ++ final.resolveBuildSystem {
          setuptools = [ ];
          cython = [ ];
        };
    });

    # `lief` links the C++ runtime, `autoPatchelfHook` has to find it for Linux.
    lief = prev.lief.overrideAttrs (old: {
      buildInputs =
        (old.buildInputs or [ ]) ++ lib.optional pkgs.stdenv.hostPlatform.isLinux pkgs.stdenv.cc.cc.lib;
    });

    # Narrow rebuild triggers to relevant files to avoid pulling in the whole
    # source tree and thrashing the cache for it.
    dash-base-sdk = prev.dash-base-sdk.overrideAttrs (_: {
      src = lib.fileset.toSource {
        root = workspaceRoot;
        fileset = lib.fileset.unions [
          (workspaceRoot + "/pyproject.toml")
          (workspaceRoot + "/uv.lock")
        ];
      };
    });
  };

  # uv2nix gives each package a Darwin sandbox profile for `configd`, which
  # Nix rejects unless the sandbox is relaxed. uv builds without `configd`
  # and only loses system proxy discovery.
  #
  # A profile inherited from a dependency survives the override. Such a
  # package fails evaluation by name, so it can be cleared at its source or
  # dropped.
  strictSandbox =
    _: prev:
    let
      profile = p: p.drvAttrs.__sandboxProfile or "";
      strip =
        name: p:
        let
          stripped = p.overrideAttrs (_: {
            sandboxProfile = "";
          });
        in
        if profile stripped == "" then
          stripped
        else
          throw "python.nix: ${name} keeps a Darwin sandbox profile after strictSandbox";
    in
    lib.mapAttrs (name: p: if lib.isDerivation p && profile p != "" then strip name p else p) prev;

  pythonSet = (pkgs.callPackage pyproject-nix.build.packages { inherit python; }).overrideScope (
    lib.composeManyExtensions [
      pyproject-build-systems.overlays.default
      overlay
      overrides
      strictSandbox
    ]
  );

  # '.dev' is a union of '.lib' and '.tools', '.tools' is sourced from nixpkgs.
  # Sourcing '.lib' satisfies '.dev', and a shell may name further extras.
  venv = pythonSet.mkVirtualEnv "dash-base-sdk-${lib.concatStringsSep "-" extras}" {
    dash-base-sdk = extras;
  };
in
{
  packages = [
    venv
    pkgs.uv
  ];

  env = {
    UV_PYTHON = "${venv}/bin/python";
    UV_NO_SYNC = "1";
  };

  # `semgrep` and other Python applications place their own interpreter
  # in PATH, eclipsing our interpreter, preventing it from importing our
  # workspaces packages.
  shellHook = ''
    export PATH="${venv}/bin:$PATH"
  '';
}
