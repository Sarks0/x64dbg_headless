# initstatic

Map a PE into a static analysis session. No process is created and the target is not executed.

## arguments

`arg1` The PE file to map. It must be the same architecture as this build of x64dbg.

`[arg2]` Optional map base. When omitted, the preferred image base is used. A different base applies the image's base relocations.

## result

This command does not set any result variables.

## remarks

The session registers the module and serves its bytes through the debugger's memory reads, so `cfanal module` and `analxrefs module` can run. `run`, stepping, tracing, and software breakpoints fail with an error because static mode does not execute the target. `stop` closes the session.
