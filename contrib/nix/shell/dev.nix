# Development shell for interactive instances

{
  ci,
  cxx,
  crossTargets,
  foreignTargets,
  mods,
  nightlyWith,
  ...
}:

let
  cross = cxx.forTargets foreignTargets;
  toolchain = nightlyWith (crossTargets ++ foreignTargets);
in

ci.overrideAttrs (
  old:
  {
    # mkShell places `packages` here.
    nativeBuildInputs =
      old.nativeBuildInputs ++ cross.packages ++ mods.interactive.packages ++ [ toolchain ];

    shellHook =
      (old.shellHook or "")
      + ''
        export PATH="${toolchain}/bin:$PATH"
      ''
      + mods.interactive.shellHook;
  }
  // cross.env
)
