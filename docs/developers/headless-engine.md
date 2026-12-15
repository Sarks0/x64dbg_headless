# x64dbg headless engine

Design for a batch analysis front end on the existing debugger core: file in, analysis out, no GUI, and no target execution in the primary mode. The reusable store is the existing program database. A script can post-process that store. A Linux host comes later, by building the Windows headless binary under Wine first.

```text
x64dbg-headless analyze --file sample.exe --script post.x64dbg --out report.json
```

The primary mode maps the binary into a synthetic address space and never creates a process. Output is deterministic, and the run does not need a sandbox that allows process creation. When the loader's work is required (applied relocations at the real base, a resolved import address table), a second mode creates the process suspended and stops at the system breakpoint, before user code runs. Unpacking is a third problem and is outside this design: a packer has not executed at the system breakpoint, so a thin raw section is still packed in both modes.

Shipped analysis is the existing pass set, not a new decompiler. That set is linear analysis, control-flow analysis (block starts, blocks, functions, function ranges, and the optional exception directory), recursive analysis, advanced analysis, `analyse_nukem`, and xref analysis. Workflow parity means running those passes on a static module. Decompiler-quality pseudocode is an optional plugin that consumes the export, and this design does not name an engine for it.

`src/headless` is already the driver. `headless.exe` loads the core, implements the GUI bridge (including the disassembly selection in `guistate`), and reads commands from stdin. The batch CLI is a mode of that process: parse arguments, issue the same commands, write JSON, and exit with a status code. It is not a second program that loads the core on its own.

## Two memory providers

Analysis runs in `src/dbg`. A different `MemoryProvider` already exists for the Qt front end.

`src/cross/widgets/Bridge.h` defines `MemoryProvider` (`read`, `getRange`, `isCodePtr`, `isValidPtr`, `modBaseFromAddr`) and `DbgSetMemoryProvider`. The minidump viewer, the hex viewer, and `DbgAdapter` (ElfBug) install that provider so the Qt disassembly widgets can read bytes. `src/dbg`'s `MemRead` never calls it. Renaming one interface to match the other does not connect `cfanal` to ElfBug.

`PeFileParser` in `src/cross/minidump/FileParser.cpp` is the sketch to lift into the static provider: it maps sections at the preferred `image_base`, applies section alignment, derives page protection from section characteristics, and zero-fills past raw size. It rejects 32-bit images, refuses a read that crosses sections, applies no relocations, and does not fill import metadata. Static analysis of an x64 PE starts from that mapping. 32-bit support is a follow-up.

ElfBug (`src/cross/ElfBug`, reached from `src/cross/debugger/core/DbgAdapter.h`) is a ptrace debugger with launch, attach, breakpoints, stepping, signals, a memory map, and an ELF image. It does not run `src/dbg` analysis. It stays the live Linux debugger behind the Qt provider. The headless engine does not route static analysis through it.

## Session seam

A static run has to look like a paused debug session to the passes that already exist. Three gates fail closed today, and all three have to be satisfied before `cfanal` does any work.

`dbgisdebugging()` in `src/dbg/debugger.cpp` is `bIsDebugging && fdProcessInfo->hProcess`. `_dbg_isdebugging()` forwards to it, and that is what `DbgIsDebugging()` means inside the core. `MemRead` returns false when `DbgIsDebugging()` is false. Commands such as `analyse`, `cfanal`, and `analxrefs` are registered debug-only, so the command dispatcher drops them in the same case. Static mode sets that flag without a process handle. Register-dependent commands (`step*`, breakpoints, tracing) stay registered and return a clear error while the provider reports static mode, instead of touching a process.

`ControlFlowAnalysis` returns immediately when `ModInfoFromAddr` is null, and the exception-directory path reads `modInfo->runtimeFunctions`. `MODINFO::load` in `src/dbg/module.cpp` already maps the file from disk, then `GetModuleInfo` fills imports, exports, sections, and the exception directory. Static mode needs a file-backed `ModLoad` that reaches that parse without a debug-event file handle and without the `VirtualQueryEx` fallback. The global module list has to contain the result. A `modules()` method on the provider is not enough: the passes call `ModInfoFromAddr`.

`MemRead` walks pages and calls `MemoryReadSafePage` on `fdProcessInfo->hProcess`. `MemFindBaseAddr` and the other page queries use `VirtualQueryEx` on the same handle. The provider replaces those process calls. Its query result is a `MEMORY_BASIC_INFORMATION` (base, region size, state, protect, type), which is the shape `MemFindBaseAddr` and `MEMINFO` callers already consume. Reads must succeed across page and section boundaries inside the mapped image. `PeFileParser::read` does not, so the lifted mapper has to.

```cpp
enum class ProviderMode
{
    Process,
    Static
};

// Installed under MemRead, MemWrite, and the VirtualQuery-shaped page queries
// in src/dbg. This is not MemoryProvider in src/cross/widgets/Bridge.h.
class IMemoryProvider
{
public:
    virtual ~IMemoryProvider() = default;
    virtual bool read(duint addr, void* buf, duint size, duint* bytesRead) = 0;
    virtual bool write(duint addr, const void* buf, duint size, duint* bytesWritten) = 0;
    virtual bool query(duint addr, MEMORY_BASIC_INFORMATION* info) = 0;
    virtual ProviderMode mode() const = 0;
};
```

`ProcessMemoryProvider` is a wrapper around the current process-backed implementation. Live debugging stays byte-identical; that wrapper can be proposed upstream on its own. `FileMemoryProvider` is backed by the static image. Writes land in that image only (copy-on-write), never in the file on disk. The page cache in front of `MemRead` stays in place so cached and uncached reads keep their current split.

Imports stay in `MODINFO`. `GetModuleInfo` already builds `imports` and indexes them by IAT RVA (`importsByRva`). Thunk slots keep the bytes stored in the file. Callers that want the imported symbol use the import table. Synthesized placeholder bytes at those slots would disagree with that table and with a disassembly of the IAT page.

Relocations are applied inside the static image only when the map base differs from the preferred image base. A delta of zero is a no-op, so a test that maps at the preferred base does not exercise the reloc pass. The reloc pass is tested with `--base` set to something other than the preferred base. TLS callbacks and the entry point are recorded as metadata on the module. They are not executed. PDB loading stays on the existing dbghelp path (`MODINFO::loadSymbols`) and therefore stays on Windows. The Linux host does not promise symbols from that path.

## Analysis commands

The passes already take `(base, size)`. The commands that feed them do not: `cbInstrAnalyse`, `cbInstrCfanalyse`, `cbInstrAnalxrefs`, and the other selection-based commands call `GuiSelectionGet(GUI_DISASSEMBLY)` and then `MemFindBaseAddr`. `analrecur` already takes an address. Headless stores the selection in `guistate`, so a batch driver can set it today, and a command that ignores its arguments will still analyse the wrong range.

Each selection-based analysis command gains an explicit range. With no range argument, the GUI selection remains the default. x64dbg command arguments are comma-separated.

```text
analyse [module | start, size]
cfanal [module | start, size], [exception]
exanal [module | start, size]
anal_nukem [module | start, size]
analadv [module | start, size]
analxrefs [module | start, size]
```

`cfanal`'s extra argument is already a boolean: `argc > 1` turns on the exception directory, and the command does not parse the text. A range must not be read as that flag. The optional second argument stays the exception-directory switch (`exception` or any existing truthy token). `GuiUpdateAllViews()` stays where it is; headless already stubs the bridge.

`cbInstrAnalyse` returns true when the selection is empty and the pass analyses nothing. A range that is missing, empty, or not readable returns false, so the batch driver can map that failure onto an exit code.

## Modes

`--mode` is `static`, `suspended`, or `auto`.

`static` creates no process. The image is mapped at the preferred base unless `--base` overrides it. Relocations are applied only for a non-zero delta. Imports, exports, the exception directory, and sections come from `GetModuleInfo` on that image. Page protection comes from section characteristics.

`suspended` is today's debug loop, stopped at the system breakpoint. The loader has applied relocations and filled the IAT. User code and TLS callbacks have not run. This mode is the oracle for import symbols and for relocations at a real base. It is Windows-only, because it uses the Win32 debug API. It does not unpack.

Unpacking (run to the original entry point, let a packer stub decrypt a section) is out of scope. Both modes report `packed_hint: true` when a section's raw size is far below its virtual size. That hint does not change the mode, and the report does not describe the image as unpacked.

`auto` chooses `static` or `suspended` and nothing else. It prefers `static`. It uses `suspended` only when a Win32 debug API is available and the static mapper cannot finish module metadata it knows how to detect (an import directory or relocation directory it cannot parse into `MODINFO`). A packed hint is not one of those conditions. If neither mode can parse the file, the process exits with code 3.

## Golden tests

Compare a non-packed x64 binary analysed in `suspended` mode at M0 with the same binary analysed in `static` mode later. Normalize every address to an RVA (`va - module.base`) before comparing. Absolute VAs diverge under ASLR even when the two runs agree.

Compare:

- function start and end, as RVAs
- basic-block start and end, as RVAs
- code-to-code edges, as RVA pairs
- import edges, keyed by DLL and symbol name

Do not compare resolved IAT pointer values. Static thunk slots still hold the file's original contents; suspended slots hold loader-written addresses. A match on import edges means the same DLL and symbol, not the same target pointer.

Run one extra static case with `--base` different from the preferred image base, and check that relocated absolute references match the suspended image rebasing to that same base. Mapping only at the preferred base leaves the reloc pass untested.

## Program database

Annotations already persist. `DbSave` writes labels, comments, bookmarks, functions, arguments, loops, xrefs, and the encode map into the `.dd` JSON. Function records go through `FunctionCacheSave`. The file name comes from the debuggee's file name. Each record's module key is `ModHashFromName` (a hash of the module name). Addresses in the file are RVAs: `PrepareValue` stores `addr - base`, and `AdjustValue` adds the loaded base back.

Content identity is separate. `ModHashFromFile` is a murmurhash of the mapped file bytes, stored as `hashAlgorithm` / `hash`, and `DbCheckHash` warns when it disagrees. It is not the lookup key.

Keep that layout. A sha256 of the file bytes is an additional field next to the murmurhash (`hashAlgorithm` stays `murmurhash` so existing databases still load; `sha256` is a sibling string). Do not key the file, or the records, by sha256 or by base. A GUI session that loads the same module name already merges this database; a new primary key would miss that path.

Basic blocks are not in the database. `ControlFlowAnalysis` keeps them in `mBlocks` (`start`, `end`, `left`, `right`, `function`) and `SetMarkers` persists function ranges only. Exporting a CFG reads those blocks at the end of `cfanal` (or persists them in a later schema of the `.dd`). Schema v1 of the JSON export does not wait on a database change for blocks.

## JSON export

Schema name: `x64dbg-headless/1`. One file per module. Addresses are hex strings in the `module.base` address space. Consumers subtract `module.base` to get the RVAs the golden tests compare. `mode` is `static`, `suspended`, or `dynamic`: the live image of a sample paused by `run --analysis-out`, after its own code has run.

`functions` are the ranges `FunctionAdd` stored. `blocks` and `edges` come from `mBlocks`: `left` and `right` are the two successor starts (zero means none). `xrefs` of `target_kind: import` carry `dll` and `symbol` and do not claim the IAT slot holds a resolved pointer. `source` names the pass that produced the record (`cfanal`, `analxrefs`, `refstr`, and so on).

```json
{
  "schema": "x64dbg-headless/1",
  "module": {
    "path": "C:\\samples\\hello.exe",
    "sha256": "...",
    "murmurhash": "0x...",
    "base": "0x140000000",
    "entry": "0x140001000",
    "mode": "static",
    "packed_hint": false
  },
  "sections": [
    { "name": ".text", "va": "0x140001000", "size": "0x24000", "raw_size": "0x24000", "flags": "rx" }
  ],
  "imports": [
    { "dll": "kernel32.dll", "name": "CreateFileW", "iat_rva": "0x8000", "iat_va": "0x140008000" }
  ],
  "exports": [
    { "name": "Hello", "rva": "0x10a0", "va": "0x1400010a0" }
  ],
  "functions": [
    { "start": "0x1400010a0", "end": "0x1400012f0", "instructions": 132, "source": "cfanal" }
  ],
  "blocks": [
    { "start": "0x1400010a0", "end": "0x1400010c8", "function": "0x1400010a0", "instructions": 12 }
  ],
  "edges": [
    { "from": "0x1400010a0", "to": "0x1400010c9", "kind": "fallthrough" }
  ],
  "xrefs": [
    { "from": "0x1400010c3", "to": "0x140008000", "type": "call", "target_kind": "import", "dll": "kernel32.dll", "symbol": "CreateFileW" }
  ],
  "strings": [
    { "va": "0x140020048", "value": "hello", "encoding": "utf16", "refs": ["0x1400012a1"] }
  ],
  "annotations": { "labels": [], "comments": [] }
}
```

`edges[].kind` is `left` or `right` when the exporter is copying `mBlocks` directly, or `fallthrough` / `branch` when it can tell those apart. v1 allows either, and a given file uses one convention throughout.

## Batch driver

Extend `src/headless`. Exit codes: 0 on success, 1 when analysis fails, 2 when the script fails, 3 when the requested mode cannot handle the input (including `auto` when both static and suspended fail, and `suspended` when there is no Win32 debug API).

```text
x64dbg-headless analyze --file <path> [--base 0x...] [--mode static|suspended|auto]
                        [--script post.x64dbg] [--db <path>] [--out report.json]
x64dbg-headless export  --db <path> --format json
x64dbg-headless script  --db <path> --script <file>
x64dbg-headless run     --file <sample> [--timeout <seconds>] ...   (see Batch run below)
```

`analyze` selects the provider, file-backs `ModLoad`, runs the analysis commands over the module, optionally runs the script, saves the `.dd` when `--db` is set, and writes schema v1 when `--out` is set. `export` reopens a `.dd` and writes JSON. Blocks and edges are present when the database has them or when export reruns `cfanal` on a mapped image; a `.dd` saved by today's GUI has function ranges and no blocks, and the exporter omits `blocks` and `edges` in that case rather than inventing them. `script` reopens the database, runs the script, and can export again.

## Scripts and plugins

The script engine runs in static mode for commands that only read memory, modules, and the database. `step*`, breakpoints, and tracing return an error that names static mode.

A decompiler is not part of the core. Schema v1 already carries per-function ranges and the CFG, which is the input an external decompiler needs. Plugins already receive the database through `CB_SAVEDB` (`PLUG_CB_LOADSAVEDB` in `src/dbg/database.cpp`). A decompiler plugin consumes that callback or the JSON file. No decompiler is on the critical path; RetDec and Snowman are both optional later choices, not a dependency of this design.

## Linux host

Static mode removes the debug loop. It does not remove the Win32 surface of `src/dbg` (`ntdll`, TitanEngine, dbghelp, `VirtualQueryEx`, and MSVC-only helpers). A native Linux build of `x64dbg-headless` is a port of the module, database, analysis, and command-loop slice, and it is scheduled after the Windows engine exists.

Until that port, build the Windows headless binary from Linux with the MSVC-under-Wine flow in `docs/COMPILE-linux.md`. `suspended` mode stays a Windows run even then, because it needs the debug API. `static` mode is the one that can later move, once the slice it uses is portable.

The Qt `MemoryProvider` and ElfBug keep their current roles. A native port should share ELF parsing with ElfBug when it grows an ELF mapper. It should not retarget `cfanal` through `DbgSetMemoryProvider`.

## Roadmap

M0. The fork builds and `headless.exe` runs under Windows CI. The session inventory is `docs/developers/headless-session-inventory.md`. The suspended-mode RVA oracle is `src/tests/analysis_oracle`: functions, a code-to-code xref to `OracleLeaf`, and kernel32 imports by symbol.

M1. Analysis commands take a module or a `start, size` range. The GUI selection remains the default. `cfanal` keeps its exception-directory switch. An empty or unreadable range returns false. This patch can go upstream.

M2. `ProcessMemoryProvider` behind `MemRead` and the page query, plus file-backed `ModLoad` that fills `MODINFO` without `hProcess`, plus a debugging flag that does not require a process handle. Live behavior matches the M0 oracle. The refactor can go upstream; the static provider stays in the fork. After this step, a static `cfanal` smoke test is the check that the session seam holds, not a bare memory read.

M3. `FileMemoryProvider`: the `PeFileParser` section map, cross-page reads, relocations when the base is not preferred, page flags, and `GetModuleInfo` so `cfanal` sees the exception directory. x64 only. Hello-world functions and code-to-code xrefs match the oracle on RVAs. Import edges match by symbol.

M4. `analyze` / `export` / `script` on the existing headless process, schema v1 including blocks and edges, and the exit codes above. `--mode auto` chooses static or suspended and records `packed_hint` without treating it as an unpack.

M5. `dbsave` from the headless run and `dbload` in the GUI, on the existing name-keyed `.dd`. Add the `sha256` field beside the murmurhash. Leave the lookup key alone.

M6. Scripts that only read memory, modules, and the database run in static mode. `step*`, breakpoints, and tracing return a clear error in that mode.

M7. Document and flag `suspended` as the loader image it already is. Packed binaries stay a known limit in both modes.

M8. Wine-hosted build of the Windows static headless binary, using `docs/COMPILE-linux.md`. A native Linux port of the analysis slice waits on that binary and is coordinated with ElfBug. The Qt provider is left as the GUI and ElfBug adapter.

M9. An optional decompiler plugin behind the JSON export and `CB_SAVEDB`. No decompiler is named in the critical path.

M1 and M2 are the patches to propose upstream, so later rebases of the fork stay small. The static mapper, the schema, and the batch subcommands are fork surface.

## Dynamic analysis

The static modes above describe a sample without running it. The end goal of this fork is dynamic analysis: an external malware-analysis application runs a sample under the debugger, with no GUI, inside a container. Static mode stays as the triage step before detonation and as the report format.

`headless.exe` can already `init`, `run`, step, and set breakpoints, because it loads the full core. What it cannot do is be driven by another program. Its stdin protocol is free text, a failure prints `[FAIL] command failed` with no command identity, and debug events (pause, breakpoint, exception, module load, exit) reach the client only as log lines.

### Environment

The debug engines use the Win32 debug API, so the sample runs on Windows and the debugger runs beside it. The client application talks to the debugger over the network. The engine does not depend on which environment hosts that Windows:

- a Windows VM packaged as a container (QEMU/KVM in a Linux container), with snapshot revert per sample
- a Windows container on a Windows host, with Hyper-V isolation rather than process isolation (a shared kernel is not a boundary for hostile code)
- Wine in a Linux container, for building and static runs; its debug API and fidelity are not sufficient for detonation

The headless binary, the protocol, and the client library are the same in all three. The container target is chosen later.

### Protocol

One process, two front ends on one dispatcher, in the way `analyzeHeadless` is a front end on Ghidra's project and analyzers:

- a live API: a long-running `headless.exe --serve` that accepts requests and pushes events
- a batch CLI: `analyze` (static, above) and `run` (dynamic, below), implemented as a fixed sequence of the same requests

Messages are JSON, one object per line. A transport carries lines: stdio first (the existing command thread), then TCP on a configured address or a named pipe. Requests carry an `id`; each gets exactly one response with that `id`. Events have no `id` and arrive in order.

```json
{"id": 7, "method": "cmd", "params": {"text": "bp kernel32.CreateFileW"}}
{"id": 7, "ok": true, "result": {"value": "0x1"}, "log": ["Breakpoint at 00007FF8... set!"]}
{"event": "paused", "reason": "breakpoint", "cip": "0x7ff8a1b2c3d0", "thread": 4120}
{"event": "module_loaded", "name": "bcrypt.dll", "base": "0x7ff8a0000000"}
{"event": "exited", "code": 0}
```

`cmd` runs any debugger command and returns its result variable and the log lines it produced. Typed methods cover what a client should not parse from logs: `launch`, `attach`, `go` / `pause` / `step`, `wait` (until paused, with a timeout), `read_memory` / `write_memory`, `registers`, `memmap`, `modules`, `dump_module`, `dump_region`, `export` (schema v1), and `shutdown`. Events come from the existing plugin callbacks (`CB_BREAKPOINT`, `CB_EXCEPTION`, `CB_LOADDLL`, `CB_CREATEPROCESS`, `CB_EXITPROCESS`, `CB_PAUSEDEBUG`, `CB_RESUMEDEBUG`), so the GUI build gains the same server as a plugin later.

### Batch run

```text
x64dbg-headless run --file <sample> [--args "..."] [--pre <script>] [--post <script>]
                    [--timeout <seconds>] [--hide] [--db <path>] [--out report.json]
                    [--dump-dir <dir>] [--dump-limit <MiB>] [--analysis-out <file>]
                    [--trace-api <module!function,...|@common>] [--trace-api-file <file>]
                    [--trace-max-hits <n>] [--watchdog <seconds>]
```

The sequence follows `analyzeHeadless`: launch at the system breakpoint, run the pre-script (breakpoints, conditional logging, debugger hiding), continue until the process exits or the timeout, pause, run the post-script (dumps, final reads), save the `.dd`, write the report, and terminate the process tree. The report is schema v1 plus a `dynamic` object: the event log, breakpoint hit counts, modules loaded at runtime, and the dump files written.

Exit codes extend the static ones: 0 success, 1 analysis failure, 2 script failure, 3 the file or mode cannot be opened, 4 the timeout fired (results are still written), 5 the debugger lost the process unexpectedly, 6 the watchdog had to end a stuck run (D4).

#### What D2 implements

`--file`, `--args`, `--pre`, `--post`, `--timeout` (whole seconds, default 60, at most 604800), `--db` and `--out`. `--hide` belongs to D4; the collection options are D3, below.

- **Launch.** The sample starts suspended at the system breakpoint, as in `analyze --mode suspended`, with the command line from `--args`. A file that the loader would refuse for this build's architecture exits with 3 before anything is launched.
- **Containment.** `CreateProcess` is called with `DEBUG_PROCESS`, so the new process does not run until the debug loop continues it. The run assigns that process handle to a job object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` before that continue. Static-import `DllMain` therefore cannot `CreateProcess` a child outside the job. Every process the sample starts is killed at the end, and also if `headless.exe` itself dies. If the job cannot be set up, the process is terminated and the run fails closed with 3 instead of running uncontained. `JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION` stops children from raising error dialogs.
- **Scripts.** The pre-script runs at the system breakpoint. Each line is one debugger command, as in `script`. While the sample runs, every stop (breakpoint or exception) is recorded and the sample is continued with `erun`, which hands exceptions to the sample's own handlers. To act at a breakpoint without stopping, use the breakpoint's log text, condition and command (`SetBreakpointLog`, `SetBreakpointCommand`, `SetBreakpointFastResume`). The post-script runs only when the timeout paused a live process; if the sample exited first there is nothing to script, and the report says `skipped`.
- **Timeout.** At the deadline the run issues `pause`, retries once after 2.5 seconds, and gives up after 6 seconds (`paused_at_end: false`). The policy is in `src/dbg/runpolicy.h`, with tests in `src/dbg/tests/runpolicy_test.cpp`.
- **Database.** The session uses `--db` if given, otherwise a temporary file deleted afterwards. A database left next to a same-named sample by an earlier session is never loaded, so old breakpoints cannot fire.
- **Ending.** On every path, including failures, the run lists the processes still in the job, stops the debug session (which saves the database), and terminates the job.

#### Report

`--out` writes schema `x64dbg-headless/run-1`:

| Field | Meaning |
|---|---|
| `sample` | `path`, `sha256`, `arguments` |
| `result` | `exited`, `crashed` (D4), `timeout`, `lost`, `pre_script_failed` or `watchdog` (D4) |
| `exit_code` | The sample's exit code, when it exited |
| `paused_at_end` | On a timeout, whether the pause succeeded |
| `timeout_seconds`, `duration_ms` | The limit and the time from launch to the end of cleanup |
| `continues`, `pause_requests` | How often the run resumed the sample and asked it to pause |
| `pre_script`, `post_script` | `path` and `status`: `none`, `ok`, `failed` or `skipped` |
| `database` | The `--db` path, when given |
| `children_terminated` | `pid` and `image` of every other process still in the job at the end |
| `events`, `events_truncated` | The event log, capped at 20000 entries |

Events use the names and fields of the JSON protocol's events (`create_process`, `exit_process`, `create_thread`, `exit_thread`, `system_breakpoint`, `load_dll`, `unload_dll`, `debug_string`, `exception`, `breakpoint`), plus `t_ms`, milliseconds since launch. Addresses are lowercase hex strings.

| `modules` | Modules seen during the run, from the event log: `name`, `path`, `base`, `size`, `main`, `loaded_t_ms`, `unloaded_t_ms` |
| `collection` | With `--dump-dir` or `--analysis-out`: see D3 below |
| `api_trace` | With `--trace-api` or `--trace-api-file`: see D3 below |
| `crash` | When the sample crashed: see D4 below |
| `watchdog_seconds`, `watchdog_fired` | The `--watchdog` value and whether it fired: see D4 below |
| `hide` | With `--hide`: see D4 below |

`src/headless/tests/run_smoke.py` checks, on Windows: a run to exit with dumps, a live analysis export and a traced call; a timeout with a dump; and a child process killed at the end.

#### What D3 implements

**Collection points.** With `--dump-dir` or `--analysis-out`, the run collects at two moments:

- `exit`: a breakpoint on `ntdll!NtTerminateProcess` catches the sample ending itself (`ExitProcess`, `TerminateProcess(GetCurrentProcess())`, or a direct call). The first call with a NULL or current-process handle collects, while the address space is still intact, and the hook is removed. A call that terminates another process does not count. A sample that makes the system call itself, without going through ntdll, is not caught.
- `timeout`: when the timeout paused a live process, after the post-script, so a post-script that runs the sample to an unpacked entry point is collected there.

A sample that crashes is not collected.

**Dumps** (`--dump-dir`, created if missing). Each collection writes:

- every committed region outside image sections that is executable, or that starts with a PE header (`kind: region`): unpacked or injected code, and payloads waiting to be mapped;
- the main module and every module loaded from outside the Windows directory (`kind: module`), as their in-memory image, not the file on disk.

Files are named `<reason>_<kind>_<base>[_<module>].bin`. Unreadable pages are written as zeros and counted in `unreadable_bytes`. `--dump-limit` caps the total (default 512 MiB); one region or module is capped at 256 MiB. Anything over a cap is listed with `skipped: item_limit` or `total_limit` and no file.

**Live analysis** (`--analysis-out`). At each collection point the run reruns `cfanal` and `analxrefs` over the main module in memory and writes schema `x64dbg-headless/1` with `mode: dynamic`. The last collection wins. This sees code that a packer restored into the main module; code in a separate private region is in the dumps instead.

**API tracing** (`--trace-api`, `--trace-api-file`). Each entry is `module!function` (or `module:function`, or `module!#ordinal`), comma-separated or one per line in the file, where `#` starts a comment. `@common` adds a preset of ntdll process, thread, memory, file, registry and mutex calls, `GetProcAddress`, `IsDebuggerPresent`, and the Winsock, DNS, WinINet, WinHTTP and URLMon calls a downloader makes; the list is in `src/dbg/runcollect.h`. A bad entry exits with 3 before launch.

Each API gets a software breakpoint with break condition `0`, so the core records the hit and resumes without pausing the sample. APIs in modules that are already loaded are set after the pre-script; the rest are set as their module loads. A breakpoint the user already set at the same address is left alone (`status: conflict`). After `--trace-max-hits` hits (default 1000) an API's breakpoint is disabled (`limit_reached: true`), which keeps a hot API from slowing the sample down.

Each call records the time, thread, return address and the first four integer arguments (`rcx`, `rdx`, `r8`, `r9` on x64, the stack on x86). An argument that points at something recognisable gets a `text`: an `OBJECT_ATTRIBUTES` or `UNICODE_STRING` name, a UTF-16 or ANSI string, or an IPv4 `sockaddr`. The decoding is heuristic and never trusted for anything but display. Calls are capped at 50000 (`calls_truncated`).

The breakpoints are int3 patches in the sample's own memory, so a sample that checks its code or the API prologues for `0xCC` can see them. Hiding is D4.

`collection`:

| Field | Meaning |
|---|---|
| `dump_dir`, `dump_bytes` | The directory and the bytes written |
| `dumps` | `reason`, `kind`, `base`, `size`, then `file`, `sha256`, `unreadable_bytes` or `skipped`; regions add `type`, `protect`, `pe_header`; modules add `module`, `path`, `main` |
| `exit_hook`, `collected_at_exit` | Whether the hook was set and whether it fired |
| `analysis` | `path`, `reason` and `status`: `ok`, `analysis_failed` or `write_failed` |

`api_trace`:

| Field | Meaning |
|---|---|
| `max_hits_per_api` | The `--trace-max-hits` value |
| `apis` | `api`, `status` (`set`, `pending` when the module never loaded, `unresolved`, `conflict`, `duplicate` when another entry resolved to the same address, `failed`), `address`, `hits`, `limit_reached` |
| `calls`, `calls_truncated` | `api`, `address`, `t_ms`, `tid`, `return`, `args` (`value` and optional `text`) |

#### What D4 implements

**Crashes.** When the sample raises an exception it does not handle, the core stops at the last-chance exception. Continuing from there re-runs the faulting instruction, so before D4 a crashing sample spun until the timeout. Now the run records the exception in `crash` (`code`, `address`, `t_ms`), collects (`reason: crash`) while the memory is still intact, and passes the exception to the sample, which ends as it would without a debugger. `result` is `crashed` and the exit status is 0: the run completed. A client of the JSON protocol does the same with `cmd con 1` and then `cmd erun` (see `headless-protocol.md`).

**Watchdog** (`--watchdog`, default 300 seconds, 10 to 86400). The whole run, from launch to the report, gets `--timeout` plus `--watchdog` seconds. Past that, a watchdog thread terminates the process tree, which unblocks a debug loop that is waiting on the sample. If the run then finishes, its report has `result: watchdog` and `watchdog_fired: true`, and the exit status is 6. If it is still stuck 30 seconds later, the watchdog writes a minimal report (`complete: false`) and terminates `headless.exe` with 6. A run that is already writing its report is never interrupted by a second writer. The watchdog covers a stuck `stop`, a pre- or post-script that never returns, and analysis that takes too long; collection time counts against it.

**Elevation.** A sample whose manifest requires administrator rights used to make the core ask, in a message box, whether to restart as administrator; nobody can answer that in headless mode, so the run hung. Headless now answers no, logs that the executable requires elevation, and the run fails with 3. Run `headless.exe` elevated for such samples (a Windows container's default `ContainerAdministrator` account is elevated).

**Hiding** (`--hide`). Applied at the system breakpoint, before the pre-script, so the sample's first instruction already sees it:

- The PEB: `BeingDebugged`, the heap flags in `NtGlobalFlag`, and the process heap's `Flags` and `ForceFlags`, in the native PEB and the WoW64 one. This is the existing `HideDebugger` command.
- `_NO_DEBUG_HEAP=1` is set in `headless.exe`'s environment while the sample is created, so the sample inherits it and the loader does not switch on the debug heap. That relies on the debug engine creating the process without its own environment block; it has not been checked on Windows.
- `NtQueryInformationProcess` on the sample itself for `ProcessDebugPort`, `ProcessDebugObjectHandle` and `ProcessDebugFlags` returns what a process with no debugger gets: no port, `STATUS_PORT_NOT_SET`, and `NoDebugInherit`. `CheckRemoteDebuggerPresent` goes through the first of these. Other classes, other processes, and wrong buffer lengths reach the real call.
- `NtSetInformationThread(ThreadHideFromDebugger)` on a thread of the sample is skipped and reports success. A real hide would stop the debugger seeing that thread, and a breakpoint the thread then hits (the exit hook, a trace) would kill the sample. `NtQueryInformationThread(ThreadHideFromDebugger)` then answers TRUE for that thread, as it would after a real hide.
- `STATUS_INVALID_HANDLE` and `STATUS_HANDLE_NOT_CLOSABLE`, which a debugged process raises when it closes a bad handle and a normal process does not, are swallowed without stopping.

The three calls are answered from non-pausing breakpoints at their first instruction: the run writes the output and return length, sets the return value, and returns to the caller without running the function. The logic for what to answer is in `src/dbg/runhide.h`, with tests in `src/dbg/tests/runhide_test.cpp`.

What `--hide` does not hide: the int3 bytes of its own hooks, the exit hook and traces (a sample that reads ntdll's prologues sees them); timing differences (`rdtsc`, `GetTickCount`, `QueryPerformanceCounter`); the parent process (`headless.exe`); debug object counts from `NtQueryObject`; and system calls made without going through ntdll.

The report's `hide`:

| Field | Meaning |
|---|---|
| `peb` | Whether the PEB flags were cleared |
| `no_debug_heap` | Whether `_NO_DEBUG_HEAP` was set for the launch |
| `swallowed_exceptions` | The exception codes swallowed |
| `hooks` | `api`, `status` (as for `api_trace`), `hits`, and `answered`: calls answered without running them |
| `threads_hide_skipped` | Threads whose hide request was skipped |

`src/tests/antidebug_probe/target.cpp` is a debuggee whose exit code is a bitmask of the checks above that saw a debugger; `run_smoke.py` expects nonzero without `--hide` and zero with it, and uses the same probe's `crash` mode for the crash path.

### Milestones

D1. JSON-lines protocol over stdio in `src/headless`: request ids, `cmd` with captured log lines and result, and pushed events from the plugin callbacks. The existing text protocol stays the default for the test runner. Implemented as `headless.exe -json`; the reference is `headless-protocol.md`.

D2. `run` batch subcommand with `--timeout`, process-tree termination on every exit path, and the exit codes above. Implemented; not yet run on Windows.

D3. Collection: module and region dumps, API tracing, and a live analysis export. Implemented; not yet run on Windows.

D4. Hardening: debugger hiding (PEB flags, NtQueryInformationProcess, timing), a server that survives a debuggee crash, and a watchdog that kills a stuck debug loop. Implemented for `run` (timing is not hidden); not yet run on Windows.

D5. `headless serve`: TCP and named-pipe transports, plugins hosted with no GUI, file transfer and runs over the protocol, a Python client library, an installer for a bare Windows machine, and a recipe for a Windows VM in a Linux container. Implemented; see `headless-serve.md`.


### What D5 implements

Two deployments:

- a bare Windows machine or VM, where a client drives x64dbg through a plugin with its own listener (an MCP bridge, for example);
- a platform that runs everything in Linux containers, where Windows code needs a Windows VM inside a container.

Both use `headless serve`, documented in `headless-serve.md`:

- **Background mode:** serve does not depend on standard input. It loads plugins, logs to a file, and stops on `serve --stop`, the protocol's `shutdown`, or a console control event.
- **Transports:** TCP and named pipes, one client at a time, with an optional token. Listen policy: no wildcard addresses; anything that is not loopback needs a token and `--allow-remote`.
- **Files and runs:** with `--workdir`, `put_file`, `get_file` and `list_files` move samples and results. `run` starts `headless run` in a child process inside a kill-on-close job and answers with its report and file list.
- **Plugin compatibility:** GUI requests that plugins make get sensible answers: menu ids, the reference view as a table, "no" to prompts. The `references` method reads the reference view.
- **Batch commands skip plugins** unless given `--load-plugins`, so a run does not start a second copy of a plugin's listener.
- **Packaging:** `clients/python`, `deploy/windows/install-headless.ps1` (bare machine, optional logon task), and `deploy/windows-vm` (dockur/windows compose file, unattended setup, snapshot reset).

How a platform schedules and resets those VMs is the platform's business; `deploy/windows-vm` shows one container and a disk reset.

## Risks

Hidden process assumptions show up as `ModInfoFromAddr == nullptr` and `dbgisdebugging()` false, as well as a bad `hProcess` inside `MemRead`. The static `cfanal` smoke test after M2 is what flushes them.

Packed images stay packed in static and suspended mode. The report says so via `packed_hint` whenever raw size is far below virtual size.

Upstream work in `src/cross` moves the Qt provider and ElfBug. That collides with a native port, not with M1 and M2 in `src/dbg`. Rebase those `src/dbg` patches against `development`. A future live backend (the LLDB-remote engine proposal, issue 3997) would sit behind `ProcessMemoryProvider` and would leave the static provider in place.

The `.dd` format already holds the analysis results this design needs, except basic blocks. Extend it with the `sha256` field. Wrap it only if a later result genuinely does not fit `DbSave`.
