# cfanalyze/cfanalyse/cfanal

Do control flow analysis.

## arguments

`[module | start, size], [exception]`

When no range is given, the command analyses the memory region that contains the disassembly selection. `module` is a loaded module name, with or without its extension, and selects the memory region that contains that module's entry point. `start, size` is an explicit address and size. The command fails when the range is missing or not readable.

`exception`, `true`, or `1` uses the exception directory. On its own (`cfanal exception`) that switch keeps the disassembly selection. A size of `1` is not the switch: `cfanal start, 1` is a range. `cfanal module, 1` is the module plus the switch, because the first argument names a loaded module.

## results

This command does not set any result variables.
