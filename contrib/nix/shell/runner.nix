# Development shell for continuous integration, which also cross-compiles

{
  lite,
  mods,
  without,
  ...
}:

without [
  "llvm"
  "rust"
] lite
++ [
  mods.bazel
  mods.codeql
  mods.llvmCross
  mods.rustCross
]
