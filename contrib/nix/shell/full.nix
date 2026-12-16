# Development shell that also writes the test corpora

{
  mods,
  runner,
  without,
  ...
}:

without [ "python" ] runner
++ [
  mods.corpora
  mods.pythonCorpora
]
