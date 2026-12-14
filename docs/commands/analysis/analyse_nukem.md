# analyse_nukem/analyze_nukem/anal_nukem

Do function analysis using nukem's algorithm.

## arguments

`[module | start, size]`

When no range is given, the command analyses the memory region that contains the disassembly selection. `module` is a loaded module name, with or without its extension, and selects the memory region that contains that module's entry point. `start, size` is an explicit address and size. The command fails when the range is missing or not readable.

## result

This command does not set any result variables.
