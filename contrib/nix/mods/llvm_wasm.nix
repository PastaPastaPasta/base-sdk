# WebAssembly targets, which have no libc or sysroot

{ ... }:

let
  # rustc links wasm32 with its own rust-lld, so a C driver is all a target
  # needs.
  target = clangTarget: {
    inherit clangTarget;
    flags = [ ];
    cOnly = true;
  };
in
{
  triples = {
    "wasm32-unknown-unknown" = target "wasm32-unknown-unknown";
    "wasm32-wasip1" = target "wasm32-wasip1";
  };

  packages = [ ];
  env = { };
  resourcePaths = [ ];
}
