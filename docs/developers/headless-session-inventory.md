# Headless session inventory

M0 map of the live-session assumptions that static analysis has to satisfy. The commands below already accept a module or an explicit range; see the analysis command pages. The suspended-mode oracle is `src/tests/analysis_oracle`.

## What a static session has to satisfy

`dbgisdebugging()` in `src/dbg/debugger.cpp` is `bIsDebugging && fdProcessInfo->hProcess`. `_dbg_isdebugging()` forwards to it, and that is `DbgIsDebugging()` inside the core. `MemRead` returns false when that flag is false, and the analysis commands are registered debug-only, so the dispatcher drops them in the same case.

`MemRead` (`src/dbg/memory.cpp`) walks pages and calls `MemoryReadSafePage` on `fdProcessInfo->hProcess`. `MemFindBaseAddr` reads the memory-page map, and that map is built with `VirtualQueryEx` on the same handle. `MemReadDumb`, which the analysis passes use to copy a range, calls the same page reader and leaves unread bytes as `0xCC`.

`ControlFlowAnalysis` returns immediately when `ModInfoFromAddr` is null, and the exception-directory path reads `modInfo->runtimeFunctions`. `MODINFO::load` maps the file from disk, then falls back to `VirtualQueryEx` plus `MemRead` when the file cannot be mapped. The passes call `ModInfoFromAddr`. A provider `modules()` list does not replace the global module list.

`src/cross/widgets/Bridge.h` `MemoryProvider` is a separate seam. `MemRead` does not call it.

## Selection-based analysis

These commands used to ignore their arguments and call `GuiSelectionGet(GUI_DISASSEMBLY)`, then `MemFindBaseAddr`:

- `analyse` / `analyze` / `anal`
- `cfanal` / `cfanalyse` / `cfanalyze`
- `exanal` / `exanalyse` / `exanalyze`
- `anal_nukem` / `analyze_nukem` / `analyse_nukem`
- `analxrefs` / `analx`
- `analadv`

`analrecur` already takes an address. With no range argument, the disassembly selection is still the default. Headless stores that selection in `guistate` when the core sends `GUI_DISASSEMBLE_AT` (`src/headless/headless.cpp`). At the system breakpoint that address is in ntdll, so a selection-based `cfanal` analyses the ntdll region that contains CIP, not the debuggee. `cfanal module.exe` analyses the memory region that contains that module's entry point. That is one region, the same shape as the selection form. A sweep from the image base would start at the DOS header.

`cfanal`'s extra argument used to mean "use the exception directory" for any text, because the command only checked `argc > 1`. The switch is now `exception`, `true`, or `1`. `cfanal start, 1` is a range. `cfanal module, 1` is the module plus the switch. An empty selection, an unknown module, or a range whose base is not readable returns false. The GUI calls `cfanal` with no arguments (`src/gui/Src/Gui/CPUDisassembly.cpp`).

## Oracle

`src/tests/analysis_oracle` loads a CRT-free x64/x86 image, stops at the system breakpoint, and runs `cfanal <module>, exception` plus `analxrefs <module>`. The plugin logs RVA lines tagged `[analysis-oracle]`:

- `module`, `base`, `size`, `entry_rva`, `mode=suspended`
- `import dll name iat_rva` for `OutputDebugStringA`, `GetCurrentProcessId`, and `ExitProcess` (kernel32)
- `export` RVAs for `OracleLeaf` and `OracleCaller`
- `function rva start-end` for the debuggee module, sorted by start
- `xref to_rva from_rva` for in-module references to `OracleLeaf`

The test asserts those facts. It does not freeze absolute VAs. Later static runs compare the same RVA lines.

The negative checks live in the plugin, because a failing script command aborts the script: `cfanal no_such_module_oracle` and `analyse 0, 0` must return false, and `cfanal` with no arguments must return true.

## Still process-backed

These stay behind the process provider. Static mode should reject the commands that need them rather than answering them from a mapped file.

- Thread, handle, and stack walks (`src/dbg/handles.cpp`, `src/dbg/stackinfo.cpp`, `src/dbg/debugger.cpp`) use `fdProcessInfo`.
- Symbol download uses dbghelp against the debuggee.
- `VirtualQueryEx` also appears in the memory map and the module-load fallback (`src/dbg/memory.cpp`, `src/dbg/module.cpp`).
- Stepping, breakpoints, and tracing write the debuggee and require a thread context.

`initstatic <file> [, base]` opens that session. It maps the PE, loads the module from the file, fills the memory map from the static provider, and points the disassembly at the entry point. `stop` closes it. `src/tests/static_oracle` runs `cfanal` there without a process.

`src/tests/run.py` knows a `StaticEngine` value. That selects `StaticEngine\TitanEngine.dll` as the debug engine. It is not this file-backed provider.
