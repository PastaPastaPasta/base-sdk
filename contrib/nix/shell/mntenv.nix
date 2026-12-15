# Development shell for interactive instances of maintainers

{ full, mods, ... }:

full ++ [ mods.interactive ]
