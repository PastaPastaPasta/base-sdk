# Development shell that also writes the test corpora

{ mods, runner, ... }:

runner ++ [ mods.corpora ]
