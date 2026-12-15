# Development shell for continuous integration, which also cross-compiles

{
  lite,
  mods,
  without,
  ...
}:

without [ "rust" ] lite
++ [
  mods.bazel
  mods.codeql
  mods.cross
  mods.rustCross
]
